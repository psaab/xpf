package config

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// hostInboundAdmitsRoutingProtocol reports whether a host-inbound-traffic
// `protocols` token set admits the given routing-protocol token, honoring the
// `all` expansion (#3199 — `all` expands to every routing protocol, so it
// admits ospf/ospf3/rip). Used by the #11571 strict/tolerant migration gate.
func hostInboundAdmitsRoutingProtocol(protocols []string, token string) bool {
	for _, p := range protocols {
		if p == token {
			return true
		}
		if p == "all" {
			for _, e := range HostInboundAllExpansionProtocols() {
				if e == token {
					return true
				}
			}
		}
	}
	return false
}

// validateHostInboundManagedRoutingMismatch finds managed FRR routing
// protocols — OSPFv2, OSPFv3, or RIP, which xpf renders into FRR
// (pkg/frr/policy_render.go) — enabled on an interface whose security zone's
// effective `host-inbound-traffic protocols` set (the per-interface override
// where declared, which REPLACES the zone-level set — #6515, #3362; `all`-
// expanded) omits the matching token (ospf/ospf3/rip).
//
// The resulting strict-commit error prevents an enabled routing daemon from
// being silently isolated by the per-zone multicast gate. Tolerant load and
// peer-sync paths surface the same diagnostics as warnings and remain bootable;
// multicast without the explicit token remains denied.
//
// Scope: OSPFv2 (→ ospf), OSPFv3 (→ ospf3), and RIP (→ rip), for both the
// global `protocols` stanza and each routing-instance's protocols. BGP/LDP/MSDP
// are unicast (no multicast group) and out of scope; PIM is unmanaged today
// (docs/feature-gaps.md) so it has no managed source to cross-check.
//
// #16572: a disabled protocol (whole-protocol `disable`) or a disabled
// OSPF/OSPFv3 interface is not enabled at all, so it is skipped here
// exactly as in the FRR renderer — it must not demand admission.
//
// #16565: an effectively passive OSPF/OSPFv3 interface sends no hellos and
// forms no adjacency, so there is no host-bound multicast for the gate to
// isolate and it needs no host-inbound token. OSPFv2 effective passivity is
// per-interface `passive`, or the protocol-level passive default unless the
// interface overrides it with `no-passive`; OSPFv3 carries only the
// per-interface flag. An interface named in several areas/fragments is
// active if ANY fragment for the same authored name is active (mirroring
// the renderer's union), except that the `all` wildcard is never passive:
// it expands to every zone interface, including ones with no passive
// setting, so it always requires admission.
func validateHostInboundManagedRoutingMismatch(cfg *Config) []string {
	if cfg == nil || cfg.Security.Zones == nil {
		return nil
	}
	// Build the same resolved interface-ref -> zone-name view the dataplane
	// uses: bare zone members claim the physical key and configured units,
	// while a unit-qualified entry claims exactly that unit. Quarantined zones
	// and keys claimed by multiple zones are omitted, so advisories do not
	// attribute host-inbound behavior to an arbitrary sorted-name winner.
	ifZone := make(map[string]string)
	znames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		znames = append(znames, name)
	}
	sort.Strings(znames)
	// #13095: union-derived exclusion set (ZoneQuarantineNamesForConfig) so
	// this resolved view matches the dataplane's, which already uses the
	// recorded runtime zone-name set.
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	conflictedInterfaces := QuarantinedZoneInterfaceKeys(cfg)
	for _, zname := range znames {
		if _, excluded := excludedZones[zname]; excluded {
			continue
		}
		z := cfg.Security.Zones[zname]
		if z == nil { // #3494: tolerant/HA-sync path may carry a nil zone value
			continue
		}
		for _, ifEntry := range z.Interfaces {
			for _, key := range zoneIfaceLogicalKeys(cfg, ifEntry) {
				if _, conflicted := conflictedInterfaces[key]; conflicted {
					continue
				}
				if _, seen := ifZone[key]; !seen {
					ifZone[key] = zname
				}
			}
		}
	}
	if len(ifZone) == 0 {
		return nil
	}

	type managedRP struct {
		proto    string // human label for the message
		token    string // host-inbound token to require
		instance string // owning routing instance; "" is the default (MAIN) instance
		ifaces   []string
	}
	collect := func(instance string, ospf *OSPFConfig, ospfv3 *OSPFv3Config, rip *RIPConfig) []managedRP {
		var out []managedRP
		if ospf != nil && !ospf.Disable {
			active := make(map[string]bool)
			var order []string
			note := func(name string, isActive bool) {
				if _, seen := active[name]; !seen {
					order = append(order, name)
				}
				// Any-active wins (#16565): a name passive in one
				// fragment but active in another still forms an adjacency.
				active[name] = active[name] || isActive
			}
			for _, a := range ospf.Areas {
				if a == nil {
					continue
				}
				for _, i := range a.Interfaces {
					if i == nil || i.Name == "" || i.Disable {
						continue
					}
					if i.Name == "all" {
						note(i.Name, true)
						continue
					}
					effectivelyPassive := i.Passive || (ospf.PassiveDefault && !i.NoPassive)
					note(i.Name, !effectivelyPassive)
				}
			}
			var ifs []string
			for _, name := range order {
				if active[name] {
					ifs = append(ifs, name)
				}
			}
			if len(ifs) > 0 {
				out = append(out, managedRP{"ospf", "ospf", instance, ifs})
			}
		}
		if ospfv3 != nil && !ospfv3.Disable {
			active := make(map[string]bool)
			var order []string
			note := func(name string, isActive bool) {
				if _, seen := active[name]; !seen {
					order = append(order, name)
				}
				active[name] = active[name] || isActive
			}
			for _, a := range ospfv3.Areas {
				if a == nil {
					continue
				}
				for _, i := range a.Interfaces {
					if i == nil || i.Name == "" || i.Disable {
						continue
					}
					if i.Name == "all" {
						note(i.Name, true)
						continue
					}
					note(i.Name, !i.Passive)
				}
			}
			var ifs []string
			for _, name := range order {
				if active[name] {
					ifs = append(ifs, name)
				}
			}
			if len(ifs) > 0 {
				out = append(out, managedRP{"ospf3", "ospf3", instance, ifs})
			}
		}
		if rip != nil && !rip.Disable && len(rip.Interfaces) > 0 {
			out = append(out, managedRP{"rip", "rip", instance, append([]string(nil), rip.Interfaces...)})
		}
		return out
	}

	var all []managedRP
	all = append(all, collect("", cfg.Protocols.OSPF, cfg.Protocols.OSPFv3, cfg.Protocols.RIP)...)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			all = append(all, collect(ri.Name, ri.OSPF, ri.OSPFv3, ri.RIP)...)
		}
	}

	// #14354: a bare zone member fans down onto its configured units
	// (zoneIfaceLogicalKeys / InterfaceUnitRefKeys), so ifZone also carries
	// the synthetic physical-parent key. No routing daemon runs on that
	// key — it runs on the units — and its effective host-inbound set
	// ignores per-unit overrides, so checking it would duplicate the unit
	// checks and, when a unit override admits the protocol, false-reject.
	bareParentWithUnits := func(key string) bool {
		if cfg.SplitInterfaceUnitRef(key).HasUnit {
			return false
		}
		return len(InterfaceUnitRefKeys(cfg, key)) > 1
	}

	// #14354: `interface all` is scoped to its routing instance: the global
	// statement covers default-instance interfaces, an instance statement
	// only that instance's interfaces. RI ownership is resolved lazily
	// (only a wildcard needs it) through the same membership traversal the
	// dataplane snapshots use, so tunnel-stanza and dual-claim decisions
	// agree with enforcement.
	var riByInterface map[string]string
	riOwner := func(key string) string {
		if riByInterface == nil {
			riByInterface = fabricZoneRoutingInstanceByInterface(cfg)
			if riByInterface == nil {
				riByInterface = map[string]string{}
			}
		}
		return riByInterface[key]
	}

	var warnings []string
	lifelines := HostInboundLifelineSet(cfg)
	check := func(rp managedRP, ifn string) {
		if HostInboundLifelineInterface(ifn, lifelines) {
			return
		}
		zname, ok := ifZone[ifn]
		if !ok {
			return
		}
		z := cfg.Security.Zones[zname]
		if z == nil {
			return
		}
		// Match the dataplane's effective view: a per-interface override
		// replaces the zone set, with #3720 parent inheritance for units.
		effSvc, effProto, _ := z.InterfaceHostInboundEffective(ifn)
		admitted := false
		for _, svc := range effSvc {
			if HostInboundFullAdmitService(svc) {
				admitted = true
				break
			}
		}
		if admitted || hostInboundAdmitsRoutingProtocol(effProto, rp.token) {
			return
		}
		warnings = append(warnings, fmt.Sprintf(
			"protocols %s is enabled on interface %q (security zone %q), but its "+
				"effective host-inbound-traffic protocols set omits %q; host-bound "+
				"multicast for %s is denied until that protocol is admitted. Add "+
				"`host-inbound-traffic protocols %s` to zone %q (or the interface "+
				"override) to allow it.",
			rp.proto, ifn, zname, rp.token, rp.proto, rp.token, zname))
	}
	for _, rp := range all {
		for _, rawIface := range rp.ifaces {
			if rawIface == "all" {
				// Check each resolved zone member owned by this statement's
				// routing instance (#14354). Bare parent keys with
				// configured units are skipped: the daemon runs on the
				// units, whose effective sets carry the per-unit overrides.
				// This preserves quarantine, conflict and effective
				// override semantics for wildcard refs.
				ifaces := make([]string, 0, len(ifZone))
				for iface := range ifZone {
					if bareParentWithUnits(iface) {
						continue
					}
					if riOwner(iface) != rp.instance {
						continue
					}
					ifaces = append(ifaces, iface)
				}
				sort.Strings(ifaces)
				for _, iface := range ifaces {
					check(rp, iface)
				}
				continue
			}
			split := cfg.SplitInterfaceUnitRef(rawIface)
			ifRef := split.Literal
			if !split.HasUnit {
				// Routing daemons interpret a bare interface as unit 0;
				// zone membership may name only ge-0/0/1.0.
				if _, ok := ifZone[ifRef+".0"]; ok {
					ifRef += ".0"
				}
			}
			check(rp, ifRef)
		}
	}
	sort.Strings(warnings)
	return warnings
}

// validateHostInboundVRRPBypassWarnings is the #16018 (A7-03) companion to
// validateHostInboundManagedRoutingMismatch: one WARN per interface that
// carries an active VRRP instance (explicit vrrp-group or RETH-derived)
// whose security zone's effective host-inbound `protocols` set omits
// `vrrp`. Unlike the managed-routing gate this is WARN-only on every path:
// native VRRP is consumed via AF_PACKET before netfilter input, so the
// zone token does not actually gate it — the warning tells the operator
// the deny is bypassed rather than silently enforced, instead of
// hard-rejecting a config whose VRRP would in fact keep working.
func validateHostInboundVRRPBypassWarnings(cfg *Config) []string {
	if cfg == nil || cfg.Security.Zones == nil {
		return nil
	}
	ifZone := make(map[string]string)
	znames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		znames = append(znames, name)
	}
	sort.Strings(znames)
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	conflictedInterfaces := QuarantinedZoneInterfaceKeys(cfg)
	for _, zname := range znames {
		if _, excluded := excludedZones[zname]; excluded {
			continue
		}
		z := cfg.Security.Zones[zname]
		if z == nil {
			continue
		}
		for _, ifEntry := range z.Interfaces {
			for _, key := range zoneIfaceLogicalKeys(cfg, ifEntry) {
				if _, conflicted := conflictedInterfaces[key]; conflicted {
					continue
				}
				if _, seen := ifZone[key]; !seen {
					ifZone[key] = zname
				}
			}
		}
	}
	if len(ifZone) == 0 {
		return nil
	}
	bareParentWithUnits := func(key string) bool {
		if cfg.SplitInterfaceUnitRef(key).HasUnit {
			return false
		}
		return len(InterfaceUnitRefKeys(cfg, key)) > 1
	}
	var candidates []string
	ifnames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifnames = append(ifnames, name)
	}
	sort.Strings(ifnames)
	for _, ifName := range ifnames {
		ifc := cfg.Interfaces.Interfaces[ifName]
		if ifc == nil {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		for _, n := range unitNums {
			unit := ifc.Units[n]
			if unit != nil && len(unit.VRRPGroups) > 0 {
				candidates = append(candidates, fmt.Sprintf("%s.%d", ifName, n))
			}
		}
	}
	// RETH-derived instances: mirror CollectRethInstances' suppression.
	rethActive := true
	if cc := cfg.Chassis.Cluster; cc != nil && !cc.UsesRethVRRP() {
		rethActive = false
	}
	if rethActive {
		rgOwners := cfg.RethRGOwners()
		for _, ifName := range ifnames {
			rgID, owns := rgOwners[ifName]
			if !owns || rgID <= 0 {
				continue
			}
			ifc := cfg.Interfaces.Interfaces[ifName]
			if ifc == nil {
				continue
			}
			unitNums := make([]int, 0, len(ifc.Units))
			for n := range ifc.Units {
				unitNums = append(unitNums, n)
			}
			sort.Ints(unitNums)
			for _, n := range unitNums {
				unit := ifc.Units[n]
				if unit == nil || len(unit.Addresses) == 0 {
					continue
				}
				candidates = append(candidates, fmt.Sprintf("%s.%d", ifName, n))
			}
		}
	}
	sort.Strings(candidates)
	lifelines := HostInboundLifelineSet(cfg)
	seen := make(map[string]bool)
	var warnings []string
	for _, cand := range candidates {
		if seen[cand] {
			continue
		}
		seen[cand] = true
		if bareParentWithUnits(cand) {
			continue
		}
		if HostInboundLifelineInterface(cand, lifelines) {
			continue
		}
		zname, ok := ifZone[cand]
		if !ok {
			continue
		}
		z := cfg.Security.Zones[zname]
		if z == nil {
			continue
		}
		effSvc, effProto, _ := z.InterfaceHostInboundEffective(cand)
		admitted := false
		for _, svc := range effSvc {
			if HostInboundFullAdmitService(svc) {
				admitted = true
				break
			}
		}
		if admitted || hostInboundAdmitsRoutingProtocol(effProto, "vrrp") {
			continue
		}
		warnings = append(warnings, fmt.Sprintf(
			"VRRP is enabled on interface %q (security zone %q), but its "+
				"effective host-inbound-traffic protocols set omits %q; native "+
				"VRRP is received via AF_PACKET before netfilter input, so "+
				"the zone host-inbound setting does not gate VRRP advertisements "+
				"on this interface — they bypass the %q denial. Restrict the "+
				"VRRP segment with network-device ingress controls, or add "+
				"`host-inbound-traffic protocols vrrp` to zone %q (or the "+
				"interface override) to document the intended admission.",
			cand, zname, "vrrp", "vrrp", zname))
	}
	sort.Strings(warnings)
	return warnings
}

// validateDefaultPolicyLogWarnings emits a WARN-only commit-time message when
// `security policies default-policy-log session-init/session-close` is
// configured together with a default-DENY or default-REJECT verdict (#3534).
// The session-init/session-close RT_FLOW records fire only for a default-PERMIT
// verdict (which installs a session); a deny/reject verdict installs no session
// and is already logged via the policy-deny RT_FLOW record, so the flags are
// accepted-but-inert. It is never an error: the stanza is valid and a hard
// reject would brick a boot on a previously-committed value.
func validateDefaultPolicyLogWarnings(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	// #7422 row 13: the DECISION lives in DefaultPolicyLogFlagsInert so this
	// advisory and the three renderers that surface the flags cannot disagree
	// about which case is inert. The wording below stays here; only the
	// predicate is shared.
	if !DefaultPolicyLogFlagsInert(cfg) {
		return nil
	}
	var modes []string
	if cfg.Security.DefaultPolicyLogSessionInit {
		modes = append(modes, "session-init")
	}
	if cfg.Security.DefaultPolicyLogSessionClose {
		modes = append(modes, "session-close")
	}
	action := "deny-all"
	if cfg.Security.DefaultPolicy == PolicyReject {
		action = "reject-all"
	}
	return []string{fmt.Sprintf(
		"security policies default-policy-log `%s` is inert under default-policy "+
			"%s: a deny/reject verdict installs no session, so no RT_FLOW "+
			"session-init/session-close record is produced (the default verdict "+
			"is already logged via the policy-deny RT_FLOW record). These flags "+
			"take effect only with `default-policy permit-all`",
		strings.Join(modes, "/"), action)}
}

// validatePolicyLogInertOnDenyWarnings emits a WARN-only commit-time message
// for each NAMED or GLOBAL security policy whose terminal action is deny/reject
// yet configures `then log session-init` and/or `session-close` (#4373 E1,
// avo-review-007). This is the per-policy analog of the default-policy advisory
// above (validateDefaultPolicyLogWarnings, #3534).
//
// The confusion: an operator writes `then reject; then log session-close`
// expecting a close record when the flow is rejected. But a deny/reject verdict
// installs NO session, so the RT_FLOW SESSION_CREATE / SESSION_CLOSE records
// those flags request never fire — session-close has no session to close.
// The deny is instead logged unconditionally via the RT_FLOW policy-deny record
// (userspace-dp emit_policy_deny_event fires on EVERY non-permit verdict, never
// gated on a per-policy log flag), so `then log session-init` is redundant and
// `then log session-close` is inert. `then log` session records fire only for a
// `then permit` policy, whose admitted session the dataplane stamps the log
// flags onto at install (the #2508 per-policy path). Without this advisory the
// operator sees a policy that REPORTS session-close logging (REST/gRPC/CLI show
// the flag) yet produces no close record — a silent observability gap.
//
// WARN-only: `then log` on a deny/reject is valid Junos syntax and a hard
// reject would brick a previously-committed config (#1960 no-brick doctrine).
// The bare-`then log` gate (validatePolicyLogActionStrict, #3060) still applies
// independently. Iteration is over the ordered policy slices (zone-pair, then
// global), so the warnings are stable across commits.
func validatePolicyLogInertOnDenyWarnings(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var warnings []string
	check := func(who string, pol *Policy) {
		if pol == nil || pol.Log == nil {
			return
		}
		if pol.Action != PolicyDeny && pol.Action != PolicyReject {
			return
		}
		if !pol.Log.SessionInit && !pol.Log.SessionClose {
			return
		}
		var modes []string
		if pol.Log.SessionInit {
			modes = append(modes, "session-init")
		}
		if pol.Log.SessionClose {
			modes = append(modes, "session-close")
		}
		action := "deny"
		if pol.Action == PolicyReject {
			action = "reject"
		}
		warnings = append(warnings, fmt.Sprintf(
			"security policy %s `then log %s` is inert under `then %s`: a "+
				"deny/reject verdict installs no session, so no RT_FLOW "+
				"session-init/session-close record is produced (the verdict is "+
				"already logged via the policy-deny RT_FLOW record). `then log` "+
				"session records fire only for a `then permit` policy (#4373)",
			who, strings.Join(modes, "/"), action))
	}
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		for _, pol := range zpp.Policies {
			if pol == nil {
				continue
			}
			check(fmt.Sprintf("%s->%s/%s", zpp.FromZone, zpp.ToZone, pol.Name), pol)
		}
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		if pol == nil {
			continue
		}
		check(fmt.Sprintf("global/%s", pol.Name), pol)
	}
	return warnings
}

// junosHostPolicySourceScoped reports whether a policy match carries a genuine
// source-address restriction — i.e. it is narrower than "any source". A match
// with only the reserved wildcards (`any`/`any-ipv4`/`any4`/`any-ipv6`/`any6`/
// the empty token) is NOT scoped; a match naming a concrete address-book entry,
// literal prefix, or feed binding IS. `source-address-excluded` is inherently a
// restriction (permit/deny all EXCEPT the named sources) and so counts as
// scoped regardless of the token. Mirrors the wildcard set recognized by
// policyMatchAddressTokenRecognized (#3958) — both ask
// IsPolicyAddressWildcardKeyword (#12242) — so the two agree on "any".
func junosHostPolicySourceScoped(m PolicyMatch) bool {
	if m.SourceAddressExcluded {
		return true
	}
	for _, a := range m.SourceAddresses {
		if a == "" || IsPolicyAddressWildcardKeyword(a) {
			continue
		}
		return true
	}
	return false
}

// junosHostPolicyStricterThanCoarseGate reports whether a `to-zone junos-host`
// policy expresses a constraint the coarse kernel host-inbound gate cannot
// enforce on the direct host-bound path, and if so a short human label for the
// reason. The nft `xpf_hostinbound` chain (the PRIMARY enforcement for
// host-bound traffic the XDP shim shunts to the kernel) is permit-by-service
// only: it admits configured `system-services`/`protocols` to a firewall-local
// address from ANY source, with no per-source or per-application DENY. So a
// junos-host policy is stricter — and therefore silently unenforced on the
// direct path — when it:
//   - denies/rejects: the coarse gate cannot deny a service it permits, OR
//   - permits but restricts the source: the coarse gate admits any source.
//
// A plain `then permit` from any source only mirrors (or loosens) the coarse
// permit-by-service gate and adds no restriction the coarse gate lacks, so it
// does NOT warn — the conservative trigger the #4146 plan calls for (warn only
// on a genuinely stricter-than-coarse-gate junos-host policy, not every one).
// An application-only scope is deliberately not a standalone trigger: the
// coarse gate already filters by service/dport, so a narrow single-port
// application largely overlaps it; only the deny and the source restriction are
// dimensions the coarse gate has no expression for at all.
func junosHostPolicyStricterThanCoarseGate(action PolicyAction, m PolicyMatch) (bool, string) {
	switch action {
	case PolicyDeny:
		return true, "deny"
	case PolicyReject:
		return true, "reject"
	}
	if junosHostPolicySourceScoped(m) {
		return true, "source-restricted permit"
	}
	// #6612: a permit narrowed on DESTINATION is stricter for the same reason a
	// source-narrowed one is — the nft chain admits every configured
	// system-service to EVERY local address in the zone, so each firewall
	// address the permit does not name falls to the junos-host default deny
	// under Junos and is admitted here. Before #6612 such a permit produced no
	// warning at all, because this predicate asked about the source alone.
	//
	// #9504 changed what the warning is FOR, not whether it fires. The
	// projection renders a destination-scoped permit as a return carrying its
	// `daddr` predicate, and #11065 adds the terminal deny for the non-permitted
	// remainder on the direct host-bound kernel path. The warning stays because
	// the userspace no-match lifeline still delivers; the permit is not fully
	// enforced there, where the coarse host-inbound admission remains the gate.
	if junosHostAddrScoped(m.DestinationAddresses) || m.DestinationAddressExcluded {
		return true, "destination-restricted permit"
	}
	// #20003: a permit narrowed by GeoIP country, ASN, or L7 dynamic-application/
	// category is stricter than the coarse kernel host-inbound gate, which cannot
	// evaluate those dimensions.
	if junosHostMatchHasUnprojectableGeoASNL7(m) {
		return true, "geo/ASN/L7-restricted permit"
	}
	return false, ""
}

// junosHostIKEFullAdmissionTokens returns effective meta-service tokens on the
// overlapping zones' effective interfaces that make an IKE overlap broad enough
// to require a shape-specific remedy. `all` expands to IKE/IPsec, while
// `any-service` bypasses the named-service union entirely.
func junosHostIKEFullAdmissionTokens(cfg *Config, zones []string) []string {
	seen := make(map[string]bool)
	add := func(svcs []string) {
		for _, raw := range svcs {
			switch s := strings.ToLower(strings.TrimSpace(raw)); s {
			case "all", "any-service":
				seen[s] = true
			}
		}
	}
	for _, zoneName := range zones {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		for _, ref := range zone.Interfaces {
			svc, _, _ := zone.InterfaceHostInboundEffective(ref)
			add(svc)
		}
	}
	out := make([]string, 0, len(seen))
	for token := range seen {
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

// validateJunosHostDirectDeliveryWarnings emits a WARN-only commit-time message
// for each `to-zone junos-host` security policy — zone-pair or global — that is
// stricter than the coarse kernel host-inbound gate can enforce on the DIRECT
// host-bound path (#4146 H-1 slice c).
//
// The gap: ordinary traffic to a firewall interface IP is delivered by the
// Linux kernel (the XDP shim shunts local-destined packets to the kernel on a
// session miss — userspace-xdp/src/lib.rs is_local_destination →
// cpumap_or_pass), whose nft `xpf_hostinbound` chain has no junos-host
// awareness: it admits configured system-services from any source with no
// per-source / per-application deny. The fine `to-zone junos-host` restriction
// runs only on the userspace AF_XDP LocalDelivery path
// (junos_host_local_policy), which a direct host-bound packet never reaches.
// So a configured deny (or source-scoped permit) to junos-host is silently
// unenforced on the primary host-bound path — a false sense of security this
// warning surfaces at commit. Secondary DNAT/static-NAT-to-self and GRE-inner
// IKE is fine-gated in userspace pre-delegation (#10525); the fine DENY
// governs there as on the direct path.
//
// It is never an error: the config is legal Junos, and the actual enforcement
// fix (withhold the IP from the local set / mirror the policy into nft) is a
// PLAN-DEFERRED availability-vs-security decision (#4146 directions a/b) — a
// hard reject would also brick a previously-committed config. Iteration is over
// the ordered policy slices (deterministic by config order), so the warnings
// are stable across commits.
func validateJunosHostDirectDeliveryWarnings(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	// #10524: the IKE shield was removed from the kernel render, but an
	// application-any DENY on an IKE-admitting ingress still deserves an
	// explicit commit advisory for the direct primary path. Do not infer the
	// policy from a program-level HasApplicationAnyDeny bit: that bit is
	// aggregate for the whole zone and could attribute a sibling policy.
	// Instead, join each policy's own application-any projected term to the
	// zone(s) it applies to and to the IKE-admission netdev subset. This advisory
	// is intentionally computed before the global RenderedPolicyKeys suppression
	// below; exact per-zone emission provenance still warns when coverage is only
	// partial, and names the policy/netdev intersection.
	projection := BuildJunosHostDenyProjection(cfg)
	var warnings []string
	policyLabels := make(map[string]string)
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil || zpp.ToZone != junosHostSelfZone {
			continue
		}
		for _, p := range zpp.Policies {
			if p != nil {
				policyLabels[JunosHostZonePairPolicyKey(zpp.FromZone, p.Name)] =
					fmt.Sprintf("%q (from-zone %q)", p.Name, zpp.FromZone)
			}
		}
	}
	for _, p := range cfg.Security.GlobalPolicies {
		if p != nil && IsHostToZoneScope(p.Match.ToZones) {
			policyLabels[JunosHostGlobalPolicyKey(p.Name)] = fmt.Sprintf("global %q", p.Name)
		}
	}
	feedBound := junosHostFeedBoundNames(cfg)
	overlapNetdevs := make(map[string]map[string]bool)
	overlapZones := make(map[string]map[string]bool)
	for _, prog := range projection.Programs {
		if !prog.HasApplicationAnyDeny || !prog.CoarseAdmitsIKE {
			continue
		}
		ingress := make(map[string]bool, len(prog.IngressNetdevs))
		for _, nd := range prog.IngressNetdevs {
			ingress[nd] = true
		}
		ingressVRF := make(map[string]map[string]bool, len(prog.IngressVRFScopes))
		for _, scope := range prog.IngressVRFScopes {
			if ingressVRF[scope.Master] == nil {
				ingressVRF[scope.Master] = make(map[string]bool, len(scope.Slaves))
			}
			for _, slave := range scope.Slaves {
				ingressVRF[scope.Master][slave] = true
			}
		}
		ikeNetdevs := make([]string, 0, len(prog.IKEExemptNetdevs))
		for _, nd := range prog.IKEExemptNetdevs {
			if ingress[nd] {
				ikeNetdevs = append(ikeNetdevs, nd)
			}
		}
		for _, scope := range prog.IKEExemptVRFScopes {
			for _, slave := range scope.Slaves {
				if ingressVRF[scope.Master][slave] {
					ikeNetdevs = append(ikeNetdevs, slave)
				}
			}
		}
		sort.Strings(ikeNetdevs)
		if len(ikeNetdevs) == 0 {
			continue
		}
		for _, term := range junosHostEffectiveTerms(cfg, prog.Zone, feedBound) {
			if !term.appAny || (term.action != PolicyDeny && term.action != PolicyReject) ||
				!projection.RenderedApplicationAnyPolicyKeysByZone[prog.Zone][term.key] {
				continue
			}
			nds := overlapNetdevs[term.key]
			if nds == nil {
				nds = make(map[string]bool)
				overlapNetdevs[term.key] = nds
			}
			for _, nd := range ikeNetdevs {
				nds[nd] = true
			}
			zones := overlapZones[term.key]
			if zones == nil {
				zones = make(map[string]bool)
				overlapZones[term.key] = zones
			}
			zones[prog.Zone] = true
		}
	}
	overlapKeys := make([]string, 0, len(overlapNetdevs))
	for key := range overlapNetdevs {
		overlapKeys = append(overlapKeys, key)
	}
	sort.Strings(overlapKeys)
	for _, key := range overlapKeys {
		netdevs := make([]string, 0, len(overlapNetdevs[key]))
		for nd := range overlapNetdevs[key] {
			netdevs = append(netdevs, nd)
		}
		sort.Strings(netdevs)
		zones := make([]string, 0, len(overlapZones[key]))
		for zone := range overlapZones[key] {
			zones = append(zones, zone)
		}
		sort.Strings(zones)
		label := policyLabels[key]
		if label == "" {
			label = fmt.Sprintf("%q", key)
		}
		serviceRemedy := "remove `ike`/`ipsec` from host-inbound-traffic or " +
			"narrow/review the policy if that admission is not intended"
		if fullTokens := junosHostIKEFullAdmissionTokens(cfg, zones); len(fullTokens) > 0 {
			serviceRemedy += fmt.Sprintf(
				"; also narrow/remove coarse `%s` host-inbound admission",
				strings.Join(fullTokens, "`/`"))
		}
		warnings = append(warnings, fmt.Sprintf(
			"security policy %s has an application-any DENY/REJECT to-zone "+
				"junos-host overlapping coarse IKE admission on netdev(s) %s "+
				"(zone(s) %s). The fine junos-host rule governs denied IKE on the "+
				"direct host-bound path; secondary DNAT/static-NAT-to-self and "+
				"GRE-inner IKE is fine-gated in userspace pre-delegation (#10525); "+
				"the fine DENY governs there as on the direct path. For the "+
				"direct-path overlap, %s (#10524; see "+
				"docs/host-inbound-service-matrix.md)",
			label, strings.Join(netdevs, ", "), strings.Join(zones, ", "),
			serviceRemedy))
	}
	// #4146: the representable ordered DENY class is now ENFORCED on the direct
	// host-bound path by the kernel nft `xpf_hostinbound` chain
	// (BuildJunosHostDenyProjection). Suppress the parity warning only for
	// policies whose rendered ordinary-zone coverage is complete. A
	// lifeline-only applicability has no kernel rule by design (lifelines are
	// NEVER-deny), but it still retains one warning for the uncovered zone.
	rendered := projection.RenderedPolicyKeys
	formatZones := func(zones []string) string {
		sorted := append([]string(nil), zones...)
		sort.Strings(sorted)
		quoted := make([]string, len(sorted))
		for i, zone := range sorted {
			quoted[i] = fmt.Sprintf("%q", zone)
		}
		return "{" + strings.Join(quoted, ", ") + "}"
	}
	coverageReason := func(key string) string {
		var extra []string
		gaps := projection.unscopableIngressByKey[key]
		if len(gaps) > 0 {
			zones := make([]string, 0, len(gaps))
			for zone := range gaps {
				zones = append(zones, zone)
			}
			sort.Strings(zones)
			var uncovered []string
			for _, zone := range zones {
				netdevs := make([]string, 0, len(gaps[zone]))
				for netdev := range gaps[zone] {
					netdevs = append(netdevs, netdev)
				}
				sort.Strings(netdevs)
				for _, netdev := range netdevs {
					reason := gaps[zone][netdev]
					switch reason {
					case junosHostNetdevAmbiguous:
						reason = "shared by multiple zones; an iifname DROP here would over-deny sibling-zone ingress"
					case junosHostNetdevVRFEnslaved:
						reason = "VRF-enslaved; LOCAL_IN iifname is the VRF master, so a DROP scoped to this slave would miss packets"
					}
					uncovered = append(uncovered, fmt.Sprintf("%q on zone %q (%s)", netdev, zone, reason))
				}
			}
			ordinary := make([]string, 0, len(projection.RenderedPolicyZoneKeys[key]))
			for zone := range projection.RenderedPolicyZoneKeys[key] {
				ordinary = append(ordinary, zone)
			}
			if len(ordinary) > 0 {
				extra = append(extra, fmt.Sprintf(
					"Scoped kernel rules remain active on ordinary zone(s) %s; direct-path ingress is not covered on %s",
					formatZones(ordinary), strings.Join(uncovered, "; ")))
			} else {
				extra = append(extra, "Direct-path ingress is not covered on "+strings.Join(uncovered, "; "))
			}
		}
		if len(projection.LifelineOnlyZones[key]) > 0 {
			ordinary := make([]string, 0, len(projection.RenderedPolicyZoneKeys[key]))
			for zone := range projection.RenderedPolicyZoneKeys[key] {
				ordinary = append(ordinary, zone)
			}
			if len(ordinary) == 0 {
				extra = append(extra, fmt.Sprintf(
					"The policy is not covered on lifeline-only zone(s) %s: no kernel junos-host rule (lifeline NEVER-deny), and the coarse gate still admits",
					formatZones(projection.LifelineOnlyZones[key])))
			} else {
				extra = append(extra, fmt.Sprintf(
					"The kernel rule is enforced on ordinary zone(s) %s but not covered on lifeline-only zone(s) %s: no kernel junos-host rule (lifeline NEVER-deny), and the coarse gate still admits",
					formatZones(ordinary), formatZones(projection.LifelineOnlyZones[key])))
			}
		}
		return strings.Join(extra, ". ")
	}
	withCoverage := func(key, warning string) string {
		if extra := coverageReason(key); extra != "" {
			return warning + ". " + extra + "."
		}
		return warning
	}
	msg := func(who, reason string) string {
		return fmt.Sprintf(
			"security policy %s expresses a %s to-zone junos-host that is not "+
				"fully enforced on the direct host-bound path. The kernel "+
				"xpf_hostinbound chain receives packets to firewall interface IPs, "+
				"but its coarse gate admits configured system-services from any "+
				"source; only representable, correctly scoped junos-host rules enforce "+
				"the finer source/application restrictions there. Unsupported policy "+
				"content or uncovered ingress scope can therefore leave this restriction "+
				"absent on one or more direct paths (#4146; see "+
				"docs/host-inbound-service-matrix.md)",
			who, reason)
	}
	// #11065 adds the terminal deny to the kernel's direct host-bound policy
	// program. Keep a permit warning because the userspace
	// evaluate_junos_host_policy_l3_aware no-match path deliberately delivers;
	// on those flows the remainder is still governed by host-inbound admission.
	permitMsg := func(who, reason string) string {
		return fmt.Sprintf(
			"security policy %s is a %s to-zone junos-host. The kernel "+
				"xpf_hostinbound path now appends a terminal deny after the permit "+
				"program, so unmatched direct host-bound traffic is dropped (#11065). "+
				"The userspace AF_XDP evaluator deliberately delivers when no "+
				"junos-host policy matches, so the permit's restriction is not enforced "+
				"on that path; host-inbound-traffic admission remains the gate there. "+
				"Review that admission for every applicable service and zone, and use "+
				"an explicit `then deny` if the userspace remainder must also be refused "+
				"(#4146, #9504; see docs/host-inbound-service-matrix.md)",
			who, reason)
	}
	pick := func(a PolicyAction) func(string, string) string {
		if a == PolicyPermit {
			return permitMsg
		}
		return msg
	}
	// Zone-pair policies: `from-zone X to-zone junos-host { policy ... }`.
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil || zpp.ToZone != "junos-host" {
			continue
		}
		for _, p := range zpp.Policies {
			if p == nil {
				continue
			}
			key := JunosHostZonePairPolicyKey(zpp.FromZone, p.Name)
			if rendered[key] && len(projection.LifelineOnlyZones[key]) == 0 {
				continue // #4146: enforced on every applicable path.
			}
			if stricter, reason := junosHostPolicyStricterThanCoarseGate(p.Action, p.Match); stricter {
				warnings = append(warnings, withCoverage(key, pick(p.Action)(fmt.Sprintf(
					"%q (from-zone %q)", p.Name, zpp.FromZone), reason)))
			} else if p.Action == PolicyPermit {
				// #7374: compare an application-narrowed permit with the
				// effective host-inbound services of each applicable zone.
				if gap, reason := junosHostPermitApplicationGapForZonePair(cfg, zpp.FromZone, p.Match); gap {
					warnings = append(warnings, withCoverage(key, permitMsg(fmt.Sprintf(
						"%q (from-zone %q)", p.Name, zpp.FromZone), reason)))
				}
			}
		}
	}
	// Global policies with a `match to-zone junos-host` context (#3639). A
	// `match from-zone junos-host` global is already hard-rejected at commit
	// (validatePolicyZoneReferencesStrict), so it never reaches here.
	for _, p := range cfg.Security.GlobalPolicies {
		// #4626 M03: a host-inbound global scopes `to-zone junos-host` alone
		// (IsHostToZoneScope); a transit or all-zones global never does.
		if p == nil || !IsHostToZoneScope(p.Match.ToZones) {
			continue
		}
		key := JunosHostGlobalPolicyKey(p.Name)
		if rendered[key] && len(projection.LifelineOnlyZones[key]) == 0 {
			continue // #4146: enforced on every applicable path.
		}
		if stricter, reason := junosHostPolicyStricterThanCoarseGate(p.Action, p.Match); stricter {
			warnings = append(warnings, withCoverage(key, pick(p.Action)(fmt.Sprintf("global %q", p.Name), reason)))
		} else if p.Action == PolicyPermit {
			// #7374: a global policy applies only to its from-zone scope.
			excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
			for _, zn := range sortedZoneNames(cfg) {
				if _, excluded := excludedZones[zn]; excluded ||
					!junosHostZoneHasOrdinaryHostInboundPath(cfg, zn) ||
					!(IsWildcardZoneSet(p.Match.FromZones) || containsZone(p.Match.FromZones, zn)) {
					continue
				}
				if gap, reason := junosHostPermitApplicationGap(cfg, zoneByName(cfg, zn), p.Match); gap {
					warnings = append(warnings, withCoverage(key, permitMsg(fmt.Sprintf("global %q", p.Name), reason)))
					break
				}
			}
		}
	}
	return warnings
}

// junosHostPermitApplicationGapForZonePair resolves the source zone(s) of a
// host-inbound zone-pair before checking the #7374 application gap. `any` is a
// wildcard, not a literal zone name; quarantined and lifeline-only zones have no
// ordinary direct host-bound path whose gate can diverge from the policy.
func junosHostPermitApplicationGapForZonePair(cfg *Config, fromZone string, m PolicyMatch) (bool, string) {
	if fromZone != "any" {
		return junosHostPermitApplicationGap(cfg, zoneByName(cfg, fromZone), m)
	}
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	for _, zn := range sortedZoneNames(cfg) {
		if _, excluded := excludedZones[zn]; excluded || !junosHostZoneHasOrdinaryHostInboundPath(cfg, zn) {
			continue
		}
		if gap, reason := junosHostPermitApplicationGap(cfg, zoneByName(cfg, zn), m); gap {
			return true, reason
		}
	}
	return false, ""
}

func junosHostZoneHasOrdinaryHostInboundPath(cfg *Config, zoneName string) bool {
	zone := zoneByName(cfg, zoneName)
	if zone == nil {
		return false
	}
	lifelines := HostInboundLifelineSet(cfg)
	for _, ref := range zone.Interfaces {
		if ref != "" && !HostInboundLifelineInterface(ref, lifelines) {
			return true
		}
	}
	return false
}

// validatePreIDDefaultPolicyLogWarnings emits a WARN-only commit-time message
// when `security pre-id-default-policy then log session-init/session-close` is
// configured. The flags are parsed and stored but have no runtime consumer in
// the userspace dataplane (#2509) — there is no pre-identification
// session-admit path to stamp the log mode onto — so the logging action is
// accepted-but-inert. It is never an error: pre-id-default-policy is valid
// Junos and a hard reject would brick a boot on a previously-inert committed
// value.
func validatePreIDDefaultPolicyLogWarnings(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	p := cfg.Security.PreIDDefaultPolicy
	if p == nil || (!p.LogSessionInit && !p.LogSessionClose) {
		return nil
	}
	var modes []string
	if p.LogSessionInit {
		modes = append(modes, "session-init")
	}
	if p.LogSessionClose {
		modes = append(modes, "session-close")
	}
	return []string{fmt.Sprintf(
		"security pre-id-default-policy `then log %s` is accepted for "+
			"compatibility but is inert in the userspace dataplane (no "+
			"pre-identification session-admit path exists to emit the "+
			"RT_FLOW session log)",
		strings.Join(modes, "/"))}
}

// hostInboundTokenExpansion expands one host-inbound token to the set of NAMED
// tokens it stands for, so a coverage comparison is made on what is actually
// admitted rather than on the spelling. `all` is the only expanding token, and
// it expands differently per kind (HostInboundAllExpansionServices vs
// HostInboundAllExpansionProtocols), which is why the kind is a parameter rather
// than the caller picking a helper. Returned tokens are lower-cased, matching
// how the dataplane keys them.
func hostInboundTokenExpansion(token string, protocols bool) []string {
	t := strings.ToLower(strings.TrimSpace(token))
	if t == "" {
		return nil
	}
	if protocols {
		if t == "all" {
			out := make([]string, 0, len(HostInboundAllExpansionProtocols()))
			for _, p := range HostInboundAllExpansionProtocols() {
				out = append(out, strings.ToLower(p))
			}
			return out
		}
		return []string{t}
	}
	exp := HostInboundServiceTokenExpansion(t)
	out := make([]string, 0, len(exp))
	for _, e := range exp {
		out = append(out, strings.ToLower(strings.TrimSpace(e)))
	}
	return out
}

// hostInboundLostTokens returns the tokens from zoneToks that the interface's
// EFFECTIVE set no longer admits, in their authored order. A zone token is
// "kept" only when EVERY token it expands to is admitted by the effective set,
// so `all` at the zone level with a narrow interface stanza is reported (it is
// genuinely narrowed) while `ssh` at the zone level with `all` on the interface
// is not (the expansion covers it).
func hostInboundLostTokens(zoneToks, effToks []string, protocols bool) []string {
	if len(zoneToks) == 0 {
		return nil
	}
	admitted := make(map[string]bool, len(effToks)*2)
	for _, t := range effToks {
		for _, e := range hostInboundTokenExpansion(t, protocols) {
			admitted[e] = true
		}
	}
	var lost []string
	for _, zt := range zoneToks {
		exp := hostInboundTokenExpansion(zt, protocols)
		if len(exp) == 0 {
			continue
		}
		covered := true
		for _, e := range exp {
			if !admitted[e] {
				covered = false
				break
			}
		}
		if !covered {
			lost = append(lost, zt)
		}
	}
	return lost
}

// validateHostInboundOverrideReplaceWarnings emits the #6515 MIGRATION advisory:
// one warning per zone interface whose per-interface `host-inbound-traffic`
// stanza REPLACES a zone-level stanza that admitted more than it does.
//
// #6515 changed the zone↔interface combination from a union to a replace, to
// match Junos ("You can configure these parameters at the zone level, in which
// case they affect all interfaces of the zone, or at the interface level.
// (Interface configuration overrides that of the zone.)"). That is a NARROWING
// for any config authored against the previous additive behaviour: an interface
// stanza that was written to ADD `protocols ospf` to a zone admitting `ssh` now
// admits ospf and NOTHING ELSE on that interface. The services most likely to
// disappear are exactly the ones an operator cannot afford to lose silently —
// ssh, https/webmgmt, ike (ESP/AH are globally accepted but IKE udp/500,4500 is
// token-gated, so tunnels stop rekeying), and unicast bgp/ospf to the interface
// address.
//
// It is worse than "new connections are refused": the #5566 reconcile rebuilds
// its admit set from the same views and DELETES established kernel conntrack
// entries to a covered firewall-local address the new set no longer admits, so a
// narrowing commit drops the operator's LIVE session to a removed service. This
// advisory therefore names every lost token at `commit check`, BEFORE the commit
// that would remove it, and tells the operator the mechanical remedy: repeat the
// zone tokens in the interface stanza.
//
// WARN-only, never a reject: the config is valid Junos and the new behaviour IS
// the Junos behaviour. Rejecting it would refuse a config Junos accepts.
//
// Scope. Emitted per ZONE INTERFACE rather than per authored stanza, because a
// unit that merely INHERITS a physical-parent override (#3720) also loses the
// zone tokens and the operator needs to see the interface whose admission
// actually changed. Lifeline interfaces (fxp0 plus explicitly configured
// control/fabric links) are skipped: they are excluded from host-inbound deny
// scoping entirely, so nothing is lost on them and an advisory would be a false
// alarm. An effective set that full-admits (`any-service`) loses nothing and is
// skipped for the same reason.
func validateHostInboundOverrideReplaceWarnings(cfg *Config) []string {
	if cfg == nil || cfg.Security.Zones == nil {
		return nil
	}
	lifelines := HostInboundLifelineSet(cfg)
	names := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		names = append(names, name)
	}
	sort.Strings(names)
	var warnings []string
	for _, name := range names {
		zone := cfg.Security.Zones[name]
		if zone == nil || zone.HostInboundTraffic == nil {
			continue // no zone-level stanza => nothing an override can replace
		}
		zoneSvc := zone.HostInboundTraffic.SystemServices
		zoneProto := zone.HostInboundTraffic.Protocols
		if len(zoneSvc) == 0 && len(zoneProto) == 0 {
			continue
		}
		refs := make([]string, 0, len(zone.Interfaces))
		seen := make(map[string]bool, len(zone.Interfaces))
		for _, ref := range zone.Interfaces {
			if ref == "" || seen[ref] {
				continue
			}
			seen[ref] = true
			refs = append(refs, ref)
		}
		sort.Strings(refs)
		for _, ref := range refs {
			if HostInboundLifelineInterface(ref, lifelines) {
				continue
			}
			effSvc, effProto, overridden := zone.InterfaceHostInboundEffective(ref)
			if !overridden {
				continue
			}
			fullAdmit := false
			for _, s := range effSvc {
				if HostInboundFullAdmitService(s) {
					fullAdmit = true
					break
				}
			}
			if fullAdmit {
				continue
			}
			zoneSvc := zone.ZoneLevelSystemServicesFor(zone.HostInboundTraffic.SystemServices, ref)
			lostSvc := hostInboundLostTokens(zoneSvc, effSvc, false)
			lostProto := hostInboundLostTokens(zoneProto, effProto, true)
			if len(lostSvc) == 0 && len(lostProto) == 0 {
				continue
			}
			var lost []string
			if len(lostSvc) > 0 {
				lost = append(lost, "system-services ["+strings.Join(lostSvc, " ")+"]")
			}
			if len(lostProto) > 0 {
				lost = append(lost, "protocols ["+strings.Join(lostProto, " ")+"]")
			}
			warnings = append(warnings, fmt.Sprintf(
				"zone %q interface %q: the per-interface host-inbound-traffic "+
					"stanza REPLACES the zone-level stanza on this interface "+
					"(Junos: \"Interface configuration overrides that of the "+
					"zone\"), so host-bound %s admitted by zone %q is DENIED "+
					"here. Repeat those tokens in the interface stanza to keep "+
					"admitting them. Established sessions to a removed service "+
					"are flushed at commit, not merely refused for new "+
					"connections (#6515, #5566).",
				name, ref, strings.Join(lost, " and "), name))
		}
	}
	return warnings
}

// validateHostInboundCrossScopeExceptWarnings emits the #12317 advisory: one
// warning per unit whose interface-level overrides — a physical-interface
// stanza and the unit's own stanza, which union under #3720 — lose admission
// to each other's exclusions. The union reapplies every contributing stanza's
// `except` list to the combined positives, so an exclusion in one scope also
// removes a service or protocol another scope names explicitly: physical
// `all; ssh except` plus unit `ssh` no longer admits TCP/22 on that unit,
// where the provenance-free union before #12317 did. That can take away a
// management session on upgrade, so the advisory names the unit, every
// contributing stanza, and each positive token the union no longer admits in
// full.
//
// It replays the resolver walk with a provenance-free union (the pre-#12317
// merge) rather than correlating raw stanzas, so ownership, quarantine and
// canonicalization are the resolver's own. WARN-only: the narrowing is the
// intended semantics. Lifeline interfaces and full-admit (`any-service`)
// results are skipped as in the #6515 advisory; an exclusion `any-service`
// makes inert narrows nothing.
func validateHostInboundCrossScopeExceptWarnings(cfg *Config) []string {
	// Without an interface-level exclusion the union and the provenance-free
	// union are identical; ValidateConfig also backs the alarm views, so skip
	// both resolver walks in that (common) case.
	if cfg == nil {
		return nil
	}
	hasExcept := false
	for _, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		for _, hib := range zone.InterfaceHostInbound {
			if hib != nil && (len(hib.systemServicesExcept) > 0 || len(hib.protocolsExcept) > 0) {
				hasExcept = true
				break
			}
		}
	}
	if !hasExcept {
		return nil
	}
	effective := ResolveInterfaceHostInbound(cfg)
	if len(effective) == 0 {
		return nil
	}
	scopes := make(map[string][]string)
	unioned := resolveInterfaceHostInbound(cfg, func(key, zone, ref string, prev, hib *HostInboundTraffic) *HostInboundTraffic {
		scopes[key] = append(scopes[key], fmt.Sprintf("zone %q interfaces %q", zone, ref))
		return MergeHostInboundTraffic(prev, &HostInboundTraffic{
			SystemServices: hib.SystemServices,
			Protocols:      hib.Protocols,
		})
	})
	keys := make([]string, 0, len(scopes))
	for key, contributors := range scopes {
		if len(contributors) > 1 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	lifelines := HostInboundLifelineSet(cfg)
	var warnings []string
	for _, key := range keys {
		eff, union := effective[key], unioned[key]
		if eff == nil || union == nil || HostInboundLifelineInterface(key, lifelines) {
			continue
		}
		fullAdmit := false
		for _, s := range eff.SystemServices {
			if HostInboundFullAdmitService(s) {
				fullAdmit = true
				break
			}
		}
		if fullAdmit {
			continue
		}
		// Equal lists lose nothing, so only differing ones are compared
		// token by token.
		var lostSvc, lostProto []string
		if !slices.Equal(union.SystemServices, eff.SystemServices) {
			lostSvc = hostInboundLostTokens(union.SystemServices, eff.SystemServices, false)
		}
		if !slices.Equal(union.Protocols, eff.Protocols) {
			lostProto = hostInboundLostTokens(union.Protocols, eff.Protocols, true)
		}
		if len(lostSvc) == 0 && len(lostProto) == 0 {
			continue
		}
		var lost []string
		if len(lostSvc) > 0 {
			lost = append(lost, "system-services ["+strings.Join(lostSvc, " ")+"]")
		}
		if len(lostProto) > 0 {
			lost = append(lost, "protocols ["+strings.Join(lostProto, " ")+"]")
		}
		warnings = append(warnings, fmt.Sprintf(
			"interface %q: the host-inbound-traffic overrides of %s apply "+
				"to this unit together and union (#3720); an except in any "+
				"of them is reapplied to the union, so the union no longer "+
				"fully admits host-bound %s here (#12317). If this unit should "+
				"still admit them, scope the except to stanzas that do not "+
				"cover this unit. Established sessions to a removed "+
				"service are flushed at commit (#5566).",
			key, strings.Join(scopes[key], " and "), strings.Join(lost, " and ")))
	}
	return warnings
}

// validateHostInboundStanzaWarnings emits every commit-time advisory drawn by a
// `host-inbound-traffic` STANZA — the #3226 `any-service` breadth notice, the
// #3226 `system-services all` scoping/upgrade notice, and the unported-service
// denial notice — for the zone-level stanza and for each per-interface override
// (#3362).
//
// It was inline in ValidateConfig until #6640. It is the last member of the
// host-inbound advisory family to join its siblings in this file, and the move
// is a pure relocation: the body is byte-identical to the inline block, the
// three closures it defines were referenced from nowhere else, and the call
// site sits at the exact position the block occupied so the ORDER of
// ValidateConfig's returned slice is unchanged.
//
// The advisories reason about the EFFECTIVE view the dataplane enforces
// (config.ResolveInterfaceHostInbound), never the raw stanzas — see the
// comments inside, and docs/host-inbound-service-matrix.md.
func validateHostInboundStanzaWarnings(cfg *Config) []string {
	var warnings []string
	// #3226: `system-services any-service` is a packet-wide host-inbound
	// full-admit, NOT a union of the known system-service tokens. On BOTH
	// enforcement layers (the nft kernel mirror `hostInboundAllowsAll` →
	// `<fam> daddr <addrs> accept` with no catch-all drop, and the Rust AF_XDP
	// classifier `all_services` short-circuit) it accepts EVERY IP protocol/port
	// — GRE/ESP/AH/OSPF/PIM/VRRP and arbitrary future protocol numbers — to the
	// zone's local firewall addresses. Junos defines `any-service` as "all system
	// services on an entire port range including the system services that are not
	// defined", so it IS the documented escape hatch; xpf's packet-wide reading is
	// a superset of that. The breadth is deliberate, so this is a WARNING, never a
	// reject. `HostInboundFullAdmitService` is the SSOT for which tokens are
	// full-admit (pkg/config/host_inbound_tokens.go). Emitted for the zone-level
	// stanza AND every per-interface override (#3362); one advisory per stanza.
	//
	// The sibling `system-services all` NO LONGER lands here: #3226 scoped it to
	// the named-service union (HostInboundAllExpansionServices), matching the
	// Junos definition ("traffic from the defined system services available on the
	// Routing Engine") and the shape #3199 gave `protocols all`. It draws the
	// separate scoping advisory below instead.
	fullAdmitAdvice := func(where string, svcs []string) {
		for _, svc := range svcs {
			if !HostInboundFullAdmitService(svc) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf(
				"%s: system-services %q is a broad packet-wide full-admit that "+
					"accepts EVERY IP protocol/port "+
					"(GRE/ESP/AH/OSPF/PIM/VRRP/future proto numbers) to the "+
					"zone's local addresses — a superset of Junos's per-service "+
					"union; if you intend only specific services, list them "+
					"explicitly. Tightening this stanza later to named services "+
					"leaves any custom-port (non-catalog) box-oriented flows "+
					"authorized until they close or time out — see the "+
					"non-catalog TCP HIGH-residual procedure in "+
					"docs/host-inbound-service-matrix.md.", where, svc))
			return // one advisory per stanza
		}
	}
	// #3226 scoping advisory for `system-services all`. The token is valid Junos
	// and is now enforced with the Junos meaning, so this is purely an UPGRADE
	// notice: a deploy that leaned on the old packet-wide breadth to admit a
	// non-named protocol/port loses that admit, and the catch-all host-inbound
	// drop is now armed for the zone.
	//
	// It is gated on the stanza's zone owning at least one NON-lifeline
	// interface, because the narrowing can only change enforcement where the
	// zone actually contributes host-inbound addresses. Lifeline interfaces
	// (fxp0 + the configured cluster control/fabric interfaces, #3277) are
	// excluded from the deny address sets by BuildZoneHostInboundViews, so a
	// lifeline-only zone emits no rules at all and `all` vs the expansion is
	// indistinguishable there. Every shipped HA config puts `system-services
	// all` on exactly such a zone (the lifeline-only `control` zone — see
	// docs/ha-cluster-userspace.conf), so an ungated advisory would fire on
	// every cluster commit forever while flagging a guaranteed no-op.
	lifelines := HostInboundLifelineSet(cfg)
	allScopingAdvice := func(where string, svcs []string, enforcing bool) {
		if !enforcing {
			return
		}
		for _, svc := range svcs {
			if strings.ToLower(strings.TrimSpace(svc)) != "all" {
				continue
			}
			warnings = append(warnings, fmt.Sprintf(
				"%s: system-services \"all\" now expands to the union of the "+
					"named system-services (Junos parity, #3226) and no longer "+
					"admits every IP protocol/port — GRE, OSPF/PIM/VRRP, "+
					"unlisted TCP/UDP ports and future protocol numbers are now "+
					"DENIED to the zone's local addresses unless listed "+
					"explicitly under system-services / protocols; use "+
					"\"any-service\" for the previous packet-wide admit. "+
					"ESP/AH are NOT affected: they keep an unconditional "+
					"global accept (host-terminated IPsec is decrypted by XFRM "+
					"before any host-inbound deny), so no action is needed for "+
					"them — and there is no esp/ah token to list in any case.", where))
			return // one advisory per stanza
		}
	}
	// #3226 fold: for several services in Juniper's `system-services`
	// enumeration xpf has no authoritative listening tuple — r2cp, rpm,
	// tcp-encap, appqoe and high-availability
	// (config.HostInboundUnportedSystemServices). Junos would open whatever port
	// applies; xpf refuses to guess, because an invented port opens a port with
	// no listener while STILL denying the port actually in use. So these tokens
	// commit (they are real Junos services — rejecting them is the #3200 parity
	// gap) but synthesize no admit on either enforcement surface.
	//
	// That divergence is fail-CLOSED but it must not be SILENT: an operator who
	// went to the trouble of naming the service plainly expects it to work.
	// Warn at the moment they name it, and name a remedy that ACTUALLY WORKS.
	//
	// `any-service` is the ONLY remedy, and the advisory names nothing else.
	// Two earlier revisions got this wrong and the history is worth keeping:
	//
	//   r3 told operators to "admit the real port with a firewall filter". False
	//     on the AF_XDP local-delivery path: #3485 deliberately runs the
	//     host-inbound gate FIRST so a denied packet incurs none of the lo0
	//     filter's side-effects (counter, log, reject reply); on a deny the lo0
	//     filter is never evaluated at all.
	//   r4 narrowed that to "kernel path only", reasoning that xpf_lo0 (hook
	//     input priority 0) runs before xpf_hostinbound (priority 10) so an lo0
	//     `accept` terminates first. The PRIORITIES are right and the CONCLUSION
	//     is wrong: in nftables `accept` ends the current BASE CHAIN, not the
	//     hook. The nftables man page is explicit — "An accept verdict ... ends
	//     the evaluation of the current base chain. ... The packet advances to
	//     the next base chain", whereas only drop "immediately ends the
	//     evaluation of the whole ruleset". So the packet still traverses
	//     xpf_hostinbound at priority 10 and still hits its catch-all drop.
	//     There is no mark, no return-path exclusion, no bypass wiring between
	//     the two chains.
	//
	// So an lo0 filter accept rescues NOTHING on EITHER surface, and the remedy
	// is withdrawn rather than narrowed. Making it work would mean building a
	// real bypass — an explicit mark set in xpf_lo0 and tested in
	// xpf_hostinbound, or merging the chains — which is a new security mechanism
	// that deliberately lets an lo0 filter override the zone host-inbound
	// default-deny. That needs its own design and threat review, and it would
	// STILL not help on the AF_XDP path without also reordering #3485. Out of
	// scope here; see docs/host-inbound-service-matrix.md.
	//
	// Gated on explicit naming only. `system-services all` also covers these
	// tokens (contributing nothing), but warning there would fire on a large
	// fraction of commits — including every lifeline-only HA `control` zone —
	// while telling the operator nothing they asked about. The `all` case is
	// documented in docs/host-inbound-service-matrix.md instead.
	//
	// SUPPRESSED when the same stanza already carries a full-admit token. The
	// advisory's entire content is "this traffic is DENIED, use any-service" —
	// but with `any-service` present nothing IS denied (the full-admit
	// short-circuit means no catch-all drop is emitted at all, and the AF_XDP
	// classifier admits unconditionally), so the warning would be false on its
	// premise AND would advise adding a token the operator has already added.
	// The two advisory passes run independently, so without this gate a stanza
	// naming both `any-service` and `rpm` emitted one warning saying
	// `any-service` admits everything and another saying rpm is denied.
	unportedAdvice := func(where string, svcs []string) {
		for _, svc := range svcs {
			if HostInboundFullAdmitService(svc) {
				return
			}
		}
		var named []string
		seen := map[string]bool{}
		for _, svc := range svcs {
			tok := strings.ToLower(strings.TrimSpace(svc))
			if !HostInboundUnportedSystemServices[tok] || seen[tok] {
				continue
			}
			seen[tok] = true
			named = append(named, tok)
		}
		if len(named) == 0 {
			return
		}
		sort.Strings(named)
		// The two reason classes describe different operator situations, so they
		// get different wording. For an operator-configured port the operator
		// KNOWS their port and can act on it; for an unsourced service nobody
		// knows it, including xpf, and saying "the port is configurable" there
		// would be a lie.
		var configured, unsourced []string
		for _, tok := range named {
			if HostInboundNoAdmitReason[tok] == HostInboundNoPortOperatorConfigured {
				configured = append(configured, tok)
			} else {
				unsourced = append(unsourced, tok)
			}
		}
		var why []string
		if len(configured) > 0 {
			why = append(why, fmt.Sprintf(
				"[%s] have an operator-configured port with no platform default, so there "+
					"is no fixed port for xpf to admit", strings.Join(configured, " ")))
		}
		if len(unsourced) > 0 {
			why = append(why, fmt.Sprintf(
				"for [%s] xpf could not find an authoritative listening port and will not "+
					"guess one", strings.Join(unsourced, " ")))
		}
		warnings = append(warnings, fmt.Sprintf(
			"%s: system-services [%s] accepted but NOT enforced — %s (a guessed port "+
				"opens an unused port while still denying the one actually in use). "+
				"Their traffic is DENIED to the zone's local addresses. The only remedy "+
				"is \"any-service\"; an lo0 input filter does NOT help, on either "+
				"enforcement path.",
			where, strings.Join(named, " "), strings.Join(why, "; ")))
	}
	hiZoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		hiZoneNames = append(hiZoneNames, name)
	}
	sort.Strings(hiZoneNames)
	// #8854: LOOP-INVARIANT. ResolveInterfaceHostInbound takes only cfg and
	// nothing in this loop mutates what it reads, so calling it per zone made
	// the tolerant compile O(Z^2 log Z) — it sorts every zone name on each
	// call. Measured on CompileConfigLenient before the hoist: 0.15s at 500
	// zones, 4.0s at 2000, 8.5s at 3000, 76s at 8000, with the resolver 86.7%
	// cumulative and slices.pdqsortOrdered 67.7% at Z=3000.
	//
	// This path is the TOLERANT one — boot and HA peer-sync — so the cost lands
	// where an operator cannot see it: a node taking 76 seconds to come up, or
	// a peer sync stalling, on a config that commits clean.
	//
	// The hoist is only safe because the resolved map does not change during
	// the loop. That was verified by instrumenting the loop to recompute the
	// map every iteration and compare against the first, then running
	// pkg/config, pkg/configstore and pkg/dataplane: zero divergences, with the
	// probe proved live by a positive control that mutated
	// zone.InterfaceHostInbound and did fire.
	//
	// Called through resolveInterfaceHostInboundFn so the ONCE-per-invocation
	// property is assertable — see
	// TestHostInboundResolverCalledOncePerValidate8854. A correctness cell
	// cannot see this: moving the call back inside the loop leaves every
	// existing test green and only the cost changes.
	resolvedHI := resolveInterfaceHostInboundFn(cfg)
	for _, name := range hiZoneNames {
		zone := cfg.Security.Zones[name]
		if zone == nil { // #3494: tolerant/HA-sync path may carry a nil zone value
			continue
		}
		// True when the zone owns an interface that contributes host-inbound
		// addresses (i.e. is not a lifeline), so the #3226 narrowing is
		// observable on this zone.
		zoneEnforces := false
		for _, ifRef := range zone.Interfaces {
			if !HostInboundLifelineInterface(ifRef, lifelines) {
				zoneEnforces = true
				break
			}
		}
		// #3226 fold: every advisory below reasons about the EFFECTIVE token
		// set — via the shared EffectiveHostInboundTokens — because that is what
		// enforcement acts on. Reasoning per RAW STANZA made the advisories
		// contradict enforcement AND each other: a zone `any-service` with a
		// per-interface `rpm` warned that rpm was DENIED when the effective set
		// admits everything. Sharing the resolver removes the whole class rather
		// than special-casing each pair. Post-#6515 that resolver REPLACES the
		// zone level with a declared interface stanza rather than unioning them.
		var zoneSvcs []string
		if zone.HostInboundTraffic != nil {
			zoneSvcs = zone.HostInboundTraffic.SystemServices
		}
		// A full-admit token anywhere in an effective set makes the scoping and
		// unported advisories moot for that set: nothing is denied, so telling
		// the operator traffic is DENIED (and to add `any-service`) would be
		// false on its premise and would advise a change already made.
		effectiveFullAdmits := func(svcs []string) bool {
			for _, svc := range svcs {
				if HostInboundFullAdmitService(svc) {
					return true
				}
			}
			return false
		}
		// #6640: the advisories below reason about the SAME EFFECTIVE VIEW the
		// dataplane enforces, resolved by config.ResolveInterfaceHostInbound —
		// which the enforcement builders in pkg/dataplane/userspace now call
		// too. Before this they unioned the zone with each RAW interface stanza
		// and modelled no physical->unit layer at all, so the two reasoned about
		// different objects and the advisory contradicted enforcement on any
		// config that used both levels.
		//
		// The resolved map is keyed by the enforcement key — a canonical logical
		// unit, or a bare physical for a unit-less interface — and its value is
		// the physical-inherited override UNIONED with the unit-level one
		// (#3720), cross-zone quarantined (#3720 M01 / #5489).
		// hiKeysFor returns the enforcement keys a raw zone-interface REF
		// governs. It is deliberately not "the ref itself": a physical ref with
		// units never reaches the dataplane as a key — the per-unit snapshot
		// consumer looks up "<phy>.<unit>" — so an advisory keyed on the bare
		// physical would describe an object nothing enforces. A unit-less
		// physical IS its own key (see ResolveHostInboundIngressInterface).
		hiKeysFor := func(ref string) []string {
			// #9821: bare-vs-unit decided by the split (declared-first). A
			// declared bare ref enumerates its units (ANY bare ref whose
			// Base stanza carries units — declared or not, legacy
			// enumeration preserved); a unit ref is its canonical Literal
			// (trailing-dot keeps the legacy single key).
			s := cfg.SplitInterfaceUnitRef(ref)
			if s.HasUnit {
				return []string{s.Literal}
			}
			if ifCfg := cfg.Interfaces.Interfaces[s.Base]; ifCfg != nil && len(ifCfg.Units) > 0 {
				units := make([]string, 0, len(ifCfg.Units))
				for unitNum := range ifCfg.Units {
					units = append(units, fmt.Sprintf("%s.%d", s.Base, unitNum))
				}
				sort.Strings(units)
				return units
			}
			return []string{s.Literal}
		}
		// hiEffectiveAt returns the effective system-service set the dataplane
		// admits on ONE enforcement key: the resolved override when one applies
		// (it REPLACES the zone level, #6515), else the zone-level set.
		hiEffectiveAt := func(key string) []string {
			ovr := resolvedHI[key]
			var is []string
			if ovr != nil {
				is = ovr.SystemServices
			}
			return EffectiveHostInboundTokens(zoneSvcs, is, ovr != nil)
		}
		// The zone-level stanza governs every enforcement key that does NOT
		// resolve to an interface-level override. #6515: an interface that
		// declares one REPLACES the zone set, so if EVERY key in the zone
		// resolves to an override, the zone-level tokens reach nothing and their
		// advisories are moot. A LIFELINE key is excluded as well: its host
		// traffic is served unconditionally (#3277), so the zone-level narrowing
		// is not observable there either — which is the false warning #6640
		// reproduced for a lifeline-only zone.
		//
		// The lookup is the RESOLVED map, not the raw stanza list, so a unit that
		// merely INHERITS a physical-parent override counts as covered. It is
		// covered: the dataplane enforces the inherited override on that unit and
		// never the zone set.
		//
		// A zone with NO interfaces keeps warning, exactly as before: the stanza
		// governs nothing yet, but the advisory is about what the operator
		// AUTHORED, and suppressing it would silence the #3226 advisory on the
		// commonest way to write one (a zone stanza authored before its
		// interfaces). Only a zone that HAS interfaces, none of which the
		// zone-level set can reach, is silenced.
		zoneObservable := !effectiveFullAdmits(zoneSvcs)
		if zoneObservable && len(zone.Interfaces) > 0 {
			reached := false
			for _, ifRef := range zone.Interfaces {
				if HostInboundLifelineInterface(ifRef, lifelines) {
					continue
				}
				for _, key := range hiKeysFor(ifRef) {
					if resolvedHI[key] == nil {
						reached = true
						break
					}
				}
				if reached {
					break
				}
			}
			zoneObservable = reached
		}
		if zone.HostInboundTraffic != nil {
			where := fmt.Sprintf("zone %q host-inbound-traffic", name)
			fullAdmitAdvice(where, zoneSvcs)
			allScopingAdvice(where, zoneSvcs, zoneEnforces && zoneObservable)
			if zoneObservable {
				unportedAdvice(where, zoneSvcs)
			}
		}
		// #3362: per-interface overrides carry the same token grammar and the
		// same packet-wide breadth, so warn on each of them too. Iterated via
		// the SSOT sorted-refs helper for deterministic advisory ordering.
		for _, ifRef := range zone.SortedInterfaceHostInboundRefs() {
			hi := zone.InterfaceHostInbound[ifRef]
			if hi == nil {
				continue
			}
			where := fmt.Sprintf("zone %q interface %q host-inbound-traffic", name, ifRef)
			// The full-admit notice stays keyed on the OVERRIDE's own tokens: it
			// reports what this stanza declares, and a zone-level `any-service`
			// already drew its own notice at the zone level.
			fullAdmitAdvice(where, hi.SystemServices)
			// #6640: the stanza's narrowing is OBSERVABLE only where the
			// dataplane acts on it, so walk the enforcement keys this ref
			// governs and ask whether ANY of them (a) is not a lifeline and
			// (b) does not full-admit once resolved. A physical stanza whose
			// unit unions an `any-service`, or a unit stanza sitting under a
			// physical `any-service`, resolves to a full admit and denies
			// nothing — the two false cases #6640 reproduced.
			//
			// The TOKEN LIST stays the stanza's OWN authored set, not the
			// resolved one. Under #6515 an interface override REPLACES the zone
			// level, so `EffectiveHostInboundTokens(zoneSvcs, hi.SystemServices,
			// true)` was already exactly hi.SystemServices here and this changes
			// no wording — but the resolved set also carries the tokens INHERITED
			// from a physical-level stanza, and naming those at the unit stanza
			// would report a service the unit stanza never accepted. That is the
			// same cry-wolf failure in a new place: one denial would draw two
			// advisories, one of them at a stanza that did not mention the
			// service.
			observable := false
			for _, key := range hiKeysFor(ifRef) {
				if HostInboundLifelineInterface(key, lifelines) {
					continue
				}
				if !effectiveFullAdmits(hiEffectiveAt(key)) {
					observable = true
					break
				}
			}
			// An override is scoped to the interface it names, so it is gated on
			// THAT interface's own lifeline status rather than the zone's — which
			// `observable` already carries, since every lifeline key is skipped
			// above.
			allScopingAdvice(where, hi.SystemServices, observable)
			if observable {
				unportedAdvice(where, hi.SystemServices)
			}
		}
	}
	return warnings
}

// resolveInterfaceHostInboundFn is the seam through which the host-inbound
// advisory pass reaches the resolver (#8854). Production always holds
// ResolveInterfaceHostInbound; the guard swaps it to COUNT calls, because the
// property being protected is "called once per invocation, not once per zone"
// and no correctness assertion can observe that. Same shape as the
// deriveKernelNameFn / directARPProbeFn seams in pkg/daemon.
var resolveInterfaceHostInboundFn = ResolveInterfaceHostInbound
