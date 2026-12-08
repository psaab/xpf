package config

import (
	"log/slog"
	"net"
	"strconv"
	"strings"
)

// ResolveSyslogSourceAddr returns the source IP to bind syslog forwarding to,
// resolved from a `security log source-interface` value (an interface name with
// an optional `.<unit>` suffix). It prefers the unit's configured
// PrimaryAddress (stripped to a bare IP); failing that it falls back to the
// first IPv4 address on the live kernel interface, and returns "" when neither
// is available.
//
// It lives in pkg/config, not pkg/daemon, so BOTH the daemon reconcile
// (applySyslogConfig) and the CLI in-process commit path (reloadSyslog /
// buildSyslogClients) resolve the global source-interface fallback identically
// — a stream configured with source-interface but no per-stream source-address
// must bind the same source IP whether the config is applied by daemon reconcile
// or a local-console commit (#5738). The split rule (first '.') mirrors
// ValidateSyslogSourceInterface exactly.
func ResolveSyslogSourceAddr(cfg *Config, srcIface string) string {
	return resolveSyslogSource(cfg, srcIface, "")
}

// ResolveSyslogSourceAddrForCollector is ResolveSyslogSourceAddr with the
// collector's address family taken into account (#15078, A47-01).
//
// The family-blind resolver returned the unit's `primary` address — inet
// wins at compile time (compiler_interfaces.go) — or else the first IPv4
// on the kernel interface. A stream to an IPv6 collector on a dual-stack
// source-interface therefore bound an IPv4 source and failed to dial for
// the life of the config (#14597's retry re-derived the same wrong-family
// address, so it could not recover).
//
// collectorHost is the stream's `host` value. When it is an IP literal,
// only addresses of that literal's family are eligible: within the
// configured addresses the family's primary/preferred wins, otherwise
// the first configured address of the family; within the kernel fallback
// the first kernel address of the family. When no address of the family
// exists the result is "" — the caller leaves the bind unbound and warns,
// rather than pinning a wrong-family source that fails the dial. When
// collectorHost is a hostname or empty it carries no family and the
// legacy family-blind behaviour is kept.
func ResolveSyslogSourceAddrForCollector(cfg *Config, srcIface, collectorHost string) string {
	family := ""
	if ip := net.ParseIP(strings.TrimSpace(collectorHost)); ip != nil {
		if ip.To4() != nil {
			family = "ipv4"
		} else {
			family = "ipv6"
		}
	}
	return resolveSyslogSource(cfg, srcIface, family)
}

// resolveSyslogSource is the shared resolver behind
// ResolveSyslogSourceAddr (family == "") and
// ResolveSyslogSourceAddrForCollector (family "ipv4"/"ipv6"). See those
// for the contract; the family only narrows which addresses are eligible.
func resolveSyslogSource(cfg *Config, srcIface, family string) string {
	// #6942: normalise exactly as ValidateSyslogSourceInterface does. The
	// validator trims before it parses, so on the strict path a value with
	// surrounding whitespace is judged in its trimmed form and then handed here
	// untrimmed — the two disagreed about the same string. The callers only
	// guard `!= ""`, which a whitespace-only value passes.
	srcIface = strings.TrimSpace(srcIface)

	// #16772: no source-interface configured is the default shape, not an
	// audit-loss condition. Return unbound silently — the #15078 WARN below
	// is only for a CONFIGURED interface with no address of the collector's
	// family. Without this, every default stream (empty per-stream and
	// global source-interface, resolved unconditionally by the daemon
	// fingerprints) logged a false "leaving the syslog source unbound
	// (#15078)" on every apply.
	if srcIface == "" {
		return ""
	}

	// Parse "iface.unit" — e.g. "reth1.100" → base="reth1", unit=100
	base, unitStr, hasUnit := strings.Cut(srcIface, ".")
	unitNum := 0
	unitOK := true
	if hasUnit {
		// #6942: the error was checked and then IGNORED — unitNum stayed 0, so
		// "reth1.abc" resolved to reth1 unit 0 and syslog bound the wrong
		// logical unit, silently and plausibly. ValidateSyslogSourceInterface
		// rejects this and its message names this exact behaviour ("a
		// non-numeric unit silently binds the syslog source to unit 0"), so the
		// strict path masked it; the lenient path (Load / SyncApply) did not.
		//
		// A BARE name legitimately means unit 0 — that is why the skip is
		// conditioned on hasUnit && parse-failed rather than on unitNum == 0.
		n, err := strconv.Atoi(unitStr)
		if err != nil {
			unitOK = false
		} else {
			unitNum = n
		}
	}
	if cfg != nil {
		if ifc, ok := cfg.Interfaces.Interfaces[base]; ok && ifc != nil && unitOK {
			if unit, ok := ifc.Units[unitNum]; ok && unit != nil {
				if addr := syslogUnitSourceAddr(unit, family); addr != "" {
					return addr
				}
			}
		}
	}
	// Fallback: address of the collector's family from the live kernel device
	// (first IPv4 when no family is known — the legacy behaviour). Resolve the
	// authored Junos ref through ResolveKernelIfName first (#19375) so DHCP
	// unit refs such as "fxp0.0" or "ge-0/0/0.0" look up the real Linux device
	// ("fxp0", "ge-0-0-0") instead of ENOENTing on the dotted ref; malformed
	// units (!unitOK) stay verbatim so #6942 never falls back to unit 0.
	kernelIface := srcIface
	if cfg != nil && unitOK {
		if resolved := cfg.ResolveKernelIfName(srcIface); resolved != "" {
			kernelIface = resolved
		}
	}
	if addrs, err := lookupSyslogKernelIfaceAddrs(kernelIface); err == nil {
		if addr := pickKernelSyslogSourceAddr(addrs, family); addr != "" {
			return addr
		}
	}
	if family != "" {
		slog.Warn("security log: no source address of the collector's family on the source-interface; "+
			"leaving the syslog source unbound (#15078)",
			"source_interface", srcIface, "family", family)
	}
	return ""
}

// syslogUnitSourceAddr picks the source address for one interface unit.
// With a family (#15078) it honours that family's primary, then preferred,
// then the first configured address of the family. Per-family primaries
// (#15653) are consulted first; the legacy single slots are still checked
// (family-filtered) for hand-built and pre-#15653 fixtures.
//
// Without a family (family == "", a hostname or empty collector on
// ResolveSyslogSourceAddrForCollector, and every ResolveSyslogSourceAddr
// call) resolution is family-unspecified: the IPv4 primary wins when one
// exists, then the IPv4 preferred, then the IPv6 primary/preferred.
// Ordering IPv4-first preserves the legacy "PrimaryAddress only" rule
// for dual-stack units (where the legacy slot held the inet primary),
// while the IPv6 fallback is what an IPv6-only unit needs: since
// #15944 H4-01 its primary lives only in PrimaryAddressV6, so the
// pre-fold `parse(unit.PrimaryAddress)` read "" and a hostname
// collector silently got no source. Family-specified calls stay
// strictly family-checked (a v6 primary never serves an IPv4
// collector) via the family arguments below.
func syslogUnitSourceAddr(unit *InterfaceUnit, family string) string {
	parse := func(cidr string) (net.IP, string) {
		if cidr == "" {
			return nil, ""
		}
		ip, _, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, ""
		}
		return ip, ip.String()
	}
	if family == "" {
		for _, cand := range []string{
			unit.PrimaryAddressForFamily(false), unit.PreferredAddressForFamily(false),
			unit.PrimaryAddressForFamily(true), unit.PreferredAddressForFamily(true),
			unit.PrimaryAddress, unit.PreferredAddress,
		} {
			if _, s := parse(cand); s != "" {
				return s
			}
		}
		return ""
	}
	ipv6 := family == "ipv6"
	for _, cand := range []string{
		unit.PrimaryAddressForFamily(ipv6), unit.PreferredAddressForFamily(ipv6),
		unit.PrimaryAddress, unit.PreferredAddress,
	} {
		if ip, s := parse(cand); s != "" && syslogIPMatchesFamily(ip, family) {
			return s
		}
	}
	for _, cidr := range unit.Addresses {
		if ip, s := parse(cidr); s != "" && syslogIPMatchesFamily(ip, family) {
			return s
		}
	}
	return ""
}

// syslogKernelIfaceAddrsFn resolves kernel addresses for a Linux interface
// name. Nil in production queries net.InterfaceByName(name).Addrs().
var syslogKernelIfaceAddrsFn func(name string) ([]net.Addr, error)

func lookupSyslogKernelIfaceAddrs(name string) ([]net.Addr, error) {
	if syslogKernelIfaceAddrsFn != nil {
		return syslogKernelIfaceAddrsFn(name)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return iface.Addrs()
}

// pickKernelSyslogSourceAddr selects an address matching family from kernel
// interface addresses, preferring global/non-link-local unicast over unzoned
// link-local addresses (e.g. fe80:: on a DHCPv6 interface, #19375).
func pickKernelSyslogSourceAddr(addrs []net.Addr, family string) string {
	fallback := ""
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP == nil || !syslogIPMatchesFamily(ipn.IP, family) {
			continue
		}
		if !ipn.IP.IsLinkLocalUnicast() && !ipn.IP.IsLinkLocalMulticast() {
			return ipn.IP.String()
		}
		if fallback == "" {
			fallback = ipn.IP.String()
		}
	}
	return fallback
}

// syslogIPMatchesFamily reports whether ip belongs to family
// ("ipv4"/"ipv6"); "" matches any family (the legacy behaviour).
func syslogIPMatchesFamily(ip net.IP, family string) bool {
	switch family {
	case "ipv4":
		return ip.To4() != nil
	case "ipv6":
		return ip.To4() == nil
	default:
		// Legacy: first IPv4 (see the kernel fallback's original rule).
		return ip.To4() != nil
	}
}
