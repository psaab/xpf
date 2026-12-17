package config

import (
	"fmt"
	"maps"
	"math"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var supportedRPMProbeTypes = map[string]struct{}{
	DefaultRPMProbeType: {},
	"tcp-ping":          {},
	"http-get":          {},
}

func parseRPMPositiveInt(probeName, testName, field, raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("services rpm probe %q test %q %s: invalid integer %q", probeName, testName, field, raw)
	}
	if n <= 0 {
		return 0, fmt.Errorf("services rpm probe %q test %q %s: must be > 0", probeName, testName, field)
	}
	return n, nil
}

func parseRPMRootPositiveInt(field, raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("services rpm %s: invalid integer %q", field, raw)
	}
	if n <= 0 {
		return 0, fmt.Errorf("services rpm %s: must be > 0", field)
	}
	return n, nil
}

func validateRPMTest(probeName string, test *RPMTest) error {
	if test.Target == "" {
		return fmt.Errorf("services rpm probe %q test %q: target is required", probeName, test.Name)
	}
	if _, ok := supportedRPMProbeTypes[test.EffectiveProbeType()]; !ok {
		return fmt.Errorf(
			"services rpm probe %q test %q: unsupported probe-type %q (want icmp-ping, tcp-ping, or http-get)",
			probeName, test.Name, test.ProbeType,
		)
	}
	if test.DestPort > 65535 {
		return fmt.Errorf("services rpm probe %q test %q destination-port: must be 1-65535", probeName, test.Name)
	}
	if test.NextHop != "" {
		nh := net.ParseIP(test.NextHop)
		if nh == nil {
			return fmt.Errorf("services rpm probe %q test %q next-hop: invalid IP address %q",
				probeName, test.Name, test.NextHop)
		}
		// The pinned host route is installed with an explicit `dev` +
		// `onlink`, so the egress interface must be named (#1827 §4.2.4).
		if test.DestinationInterface == "" {
			return fmt.Errorf("services rpm probe %q test %q: next-hop requires destination-interface "+
				"(the probe pin route needs an explicit egress device)", probeName, test.Name)
		}
		// The pin installs <target>/32 (or /128) via <next-hop>, so the
		// target must be an IP literal of the same address family.
		target := net.ParseIP(test.Target)
		if target == nil {
			return fmt.Errorf("services rpm probe %q test %q: next-hop pinning requires an IP-literal target (got %q)",
				probeName, test.Name, test.Target)
		}
		if (target.To4() == nil) != (nh.To4() == nil) {
			return fmt.Errorf("services rpm probe %q test %q: next-hop %q address family does not match target %q",
				probeName, test.Name, test.NextHop, test.Target)
		}
	}
	return nil
}

// validateRPMSourceAddressStrict rejects a malformed RPM test
// `source-address` (#2492). A non-empty but unparseable value silently
// turns the tcp-ping/http-get probe dialer into a wildcard/kernel-chosen
// source bind (net.ParseIP -> nil -> net.TCPAddr{IP:nil}), so the probe
// measures the DEFAULT uplink instead of the source-specific path the
// operator pinned. Because RPM feeds event-options / ip-monitoring
// failover, that publishes PASS for the wrong uplink (or FAILs a healthy
// source-specific path). The ICMP path already surfaces a bad source via
// its real listen error; tcp-ping/http-get had no such backstop.
//
// An unspecified source ("0.0.0.0" / "::", #14727) parses fine but is
// the wildcard itself — it pins nothing, so it is rejected for the
// same reason: the probe would measure the default uplink while the
// operator believes a source-specific path is being monitored.
//
// When the target is an IP literal, the source must share its address
// family: a v6 source can never bind a v4 destination connection (and
// vice-versa). For a hostname target the family is unknown until DNS
// resolves, so the family check is skipped — only the parse check
// applies. An EMPTY source-address is legitimate (default source bind)
// and is never rejected.
func validateRPMSourceAddressStrict(cfg *Config) error {
	if cfg == nil || cfg.Services.RPM == nil {
		return nil
	}
	for _, probe := range cfg.Services.RPM.Probes {
		if probe == nil {
			continue
		}
		for _, test := range probe.Tests {
			if test == nil || test.SourceAddress == "" {
				continue
			}
			src := net.ParseIP(test.SourceAddress)
			if src == nil || src.IsUnspecified() {
				return fmt.Errorf("services rpm probe %q test %q source-address: invalid IP address %q",
					probe.Name, test.Name, test.SourceAddress)
			}
			// Family compatibility only applies to an IP-literal target;
			// a hostname target's family is unknown at commit time.
			if target := net.ParseIP(test.Target); target != nil {
				if (src.To4() == nil) != (target.To4() == nil) {
					return fmt.Errorf(
						"services rpm probe %q test %q: source-address %q address family does not match target %q",
						probe.Name, test.Name, test.SourceAddress, test.Target)
				}
			}
		}
	}
	return nil
}

// #2614: the #2493 validateRPMScopedHostnameStrict gate (which rejected a
// hostname target on a scoped RPM test) was REMOVED. The runtime resolver
// now binds the DNS socket to the probe's VRF/path scope
// (rpm.resolveProbeTarget / probeDialer.Resolver use the same
// SO_BINDTODEVICE / SO_MARK as the probe socket), so a scoped hostname
// resolves in-context and is a legitimate configuration. See
// docs/multi-wan.md.

// validateRPMLinkLocalZoneStrict rejects an IPv6 link-local RPM target
// that carries no scope (#2494). A link-local destination (fe80::/10) is
// meaningless without a zone: the kernel cannot pick the egress link, so
// the ICMP echo goes to the wrong link or fails outright. The scope can
// come from an explicit `%zone` on the target literal (fe80::1%ge-0/0/3)
// or be derived from the test's destination-interface (the same egress
// device the probe data socket binds via SO_BINDTODEVICE). A bare
// link-local with NEITHER is unprobeable and is refused so the operator
// sees the gap at commit instead of a silently-dead probe feeding
// ip-monitoring failover.
//
// Only IP-literal targets are checked, and the literal is found in EVERY
// form the runtime accepts (#12908): a bare literal (fe80::1%ge-0/0/3), a
// schemeless bracketed host ([fe80::1%25ge-0/0/3]:8443), and a full http-get
// URL (http://[fe80::1%25ge-0/0/3]/hb) — FindTargetIPLiteral below. The gate
// used to split the raw target at '%' and hand the rest to net.ParseIP, so a
// URL-form target failed IP parsing and an unscoped http://[fe80::1]/ slipped
// past the rejection the bare form got (no DNS at commit either way). A
// hostname resolving to a link-local cannot be caught here (resolution is
// runtime); a hostname that resolves to a bare link-local would fail at
// runtime with ErrProbeSetup (the same missing-zone error in probeICMP).
// routing-instance / next-hop scopes do
// NOT supply a link scope (a VRF master device / fwmark route is not an
// egress link for fe80::), so only destination-interface satisfies the
// requirement. Strict on commit / commit-check (hard reject so the gap is
// operator-visible); lenient on load / peer-sync (warn — #1960 no-brick;
// the runtime probeICMP guard returns ErrProbeSetup for the same bare
// link-local, so a leniently-loaded test HOLDS state instead of actuating
// routes off a dead measurement). Mirrors validateRPMSourceAddressStrict.
func validateRPMLinkLocalZoneStrict(cfg *Config) error {
	if cfg == nil || cfg.Services.RPM == nil {
		return nil
	}
	for _, probe := range cfg.Services.RPM.Probes {
		if probe == nil {
			continue
		}
		for _, test := range probe.Tests {
			if test == nil || test.Target == "" {
				continue
			}
			// #12908: FindTargetIPLiteral understands the bare, bracketed and
			// URL forms, so a URL-form link-local literal is gated exactly like
			// the bare one instead of failing net.ParseIP and skipping the gate.
			ip, zone, _, _ := FindTargetIPLiteral(test.Target)
			if ip == nil || ip.To4() != nil || !ip.IsLinkLocalUnicast() {
				continue // not an IPv6 link-local literal
			}
			if zone == "" && test.DestinationInterface == "" {
				return fmt.Errorf(
					"services rpm probe %q test %q: target %q is an IPv6 link-local address "+
						"with no scope — add an explicit %%zone (fe80::1%%ge-0/0/3; in a URL "+
						"target the zone must be kernel-spelled and %%25-escaped, "+
						"http://[fe80::1%%25ge-0-0-3]/) or a destination-interface so the "+
						"probe can pick the egress link",
					probe.Name, test.Name, test.Target)
			}
		}
	}
	return nil
}

// FindTargetIPLiteral returns the IP-literal host of an RPM probe target
// together with its %zone, for every target form the runtime accepts:
//
//	bare literal          fe80::1   fe80::1%ge-0/0/3
//	schemeless bracketed  [fe80::1]:80   [fe80::1%25ge-0/0/3]:8443
//	full URL (http-get)   http://[fe80::1]/hb   https://[fe80::1%25ge-0/0/3]:8443/hb
//
// start/end delimit the literal's bytes in the target — brackets included,
// port, userinfo and path excluded — so a caller can rewrite the scope in
// place (the runtime zone attachment in pkg/rpm does exactly that). A target
// whose host is not an IP literal (a hostname, host:port, a malformed URL)
// returns a nil IP: the same population net.ParseIP already rejected, plus
// the URL form that used to hide a link-local literal from the zone gate
// (#12908). No DNS, no url.Parse — pure string inspection, so it is usable
// at commit time and stays in lockstep with what the dial path will see.
func FindTargetIPLiteral(target string) (ip net.IP, zone string, start, end int) {
	host := target
	start = 0
	if i := strings.Index(target, "://"); i >= 0 {
		host = target[i+3:]
		start = i + 3
	}
	// The authority ends at the first path/query/fragment separator — but
	// ONLY in the schemed form, and never inside brackets: a bare or
	// schemeless target is entirely literal, and a Junos zone (ge-0/0/3)
	// legally carries '/', so cutting at '/' there would truncate the zone.
	hostEnd := len(host)
	if schemed := start > 0; schemed && !strings.HasPrefix(host, "[") {
		if j := strings.IndexAny(host, "/?#"); j >= 0 {
			hostEnd = j
		}
	}
	token := host[:hostEnd]
	// Userinfo (http://user@host/) is not part of the literal.
	if at := strings.LastIndexByte(token, '@'); at >= 0 {
		token = token[at+1:]
		start += at + 1
	}
	if strings.HasPrefix(token, "[") {
		closeIdx := strings.IndexByte(token, ']')
		if closeIdx < 0 {
			return nil, "", 0, 0
		}
		// RFC 6874: inside a URL host the zone separator is %25-escaped;
		// the schemeless bracketed form may carry either spelling.
		inner := strings.ReplaceAll(token[1:closeIdx], "%25", "%")
		ip, zone = splitLiteralZone(inner)
		if ip == nil {
			return nil, "", 0, 0
		}
		return ip, zone, start, start + closeIdx + 1
	}
	// Unbracketed: only a bare literal qualifies — an unbracketed IPv6
	// cannot carry a port, and host:port / hostnames do not parse as an IP.
	ip, zone = splitLiteralZone(token)
	if ip == nil {
		return nil, "", 0, 0
	}
	return ip, zone, start, start + len(token)
}

// splitLiteralZone splits a bare IP literal off its trailing %zone.
// net.ParseIP rejects a zoned literal, so the zone is taken by hand.
func splitLiteralZone(literal string) (net.IP, string) {
	host, zone := literal, ""
	if i := strings.IndexByte(literal, '%'); i >= 0 {
		host, zone = literal[:i], literal[i+1:]
	}
	return net.ParseIP(host), zone
}

// validateRPMHTTPGetSchemeStrict rejects an http-get RPM test whose
// target carries an unsupported URL scheme (#2495) OR canonicalizes to a
// hostless URL (C179-042). The runtime probe canonicalizes a schemeless
// target (bare hostname / IP / host:port) by prepending "http://", and
// accepts an explicit "http://" or "https://" target as-is; any other
// scheme (ftp://, gopher://, …) is meaningless for an http-get probe and
// makes http.NewRequestWithContext error before a packet is sent — the
// probe never runs and publishes a permanent FAIL into event-options /
// ip-monitoring failover. A scheme is only present when the target
// contains the "://" separator; a bare "host:port" (no "://") is NOT a
// scheme and is left for the runtime to prefix with http://. Either form
// is then host-checked: a target with no host ("http://", "https://", a
// schemeless ":8080") produces a URL the client cannot dial, so the
// probe would be dead in exactly the same way — reject it too. Only the
// literal target is inspected (no DNS at commit).
//
// Strict on commit / commit-check (hard reject so the operator sees the
// bad scheme immediately); lenient on load / peer-sync (warn — #1960
// no-brick; the runtime canonicalizeHTTPTarget guard returns the same
// error for the bad scheme, so a leniently-loaded test HOLDS state
// instead of actuating routes off a probe that can never run). Mirrors
// validateRPMLinkLocalZoneStrict.
func validateRPMHTTPGetSchemeStrict(cfg *Config) error {
	if cfg == nil || cfg.Services.RPM == nil {
		return nil
	}
	for _, probe := range cfg.Services.RPM.Probes {
		if probe == nil {
			continue
		}
		for _, test := range probe.Tests {
			if test == nil || test.Target == "" {
				continue
			}
			if test.EffectiveProbeType() != "http-get" {
				continue
			}
			// C179-042: a hostless target ("http://", "https://", a
			// schemeless ":8080") canonicalizes to a URL http.NewRequest /
			// the client cannot dial — the probe never sends a packet and its
			// permanent no-run is counted as path loss into event-options /
			// ip-monitoring failover. Reject the empty host at commit so the
			// operator sees it instead of a silently dead probe. hostErr is
			// the shared message for both target forms below.
			// #11771: this error is downgraded to Warnings on tolerant load.
			// Redact the target here, and do not include url.Parse's error:
			// url.Error embeds the original credential-bearing URL.
			hostErr := func() error {
				return fmt.Errorf(
					"services rpm probe %q test %q: http-get target %q has no host "+
						"(an http-get probe needs a hostname or IP address to connect to)",
					probe.Name, test.Name, RedactURL(test.Target))
			}
			// A scheme is present only with the "://" separator; a bare
			// host:port is schemeless (the runtime prepends http://).
			if !strings.Contains(test.Target, "://") {
				// Schemeless: host-check the canonicalized "http://"+target.
				// Stay lenient on a url.Parse failure (unchanged pre-C179-042
				// behavior) so this ADDS only the empty-host rejection — a
				// malformed schemeless target still falls through to the
				// runtime, which handles it exactly as before.
				if u, err := url.Parse("http://" + test.Target); err == nil && u.Hostname() == "" {
					return hostErr()
				}
				continue
			}
			u, err := url.Parse(test.Target)
			if err != nil {
				return fmt.Errorf("services rpm probe %q test %q: invalid http-get target URL %q",
					probe.Name, test.Name, RedactURL(test.Target))
			}
			switch u.Scheme {
			case "http", "https":
				// supported
			default:
				return fmt.Errorf(
					"services rpm probe %q test %q: http-get target %q uses unsupported scheme %q "+
						"(only http and https are valid for an http-get probe)",
					probe.Name, test.Name, RedactURL(test.Target), u.Scheme)
			}
			if u.Hostname() == "" {
				return hostErr()
			}
		}
	}
	return nil
}

// validateRPMRoutingInstanceStrict rejects an RPM test whose
// `routing-instance` does not name a CONFIGURED routing instance (#2496),
// or names one that has no VRF device (#16629). The runtime binds the
// probe DATA socket to the instance's VRF device
// via SO_BINDTODEVICE — vrfDeviceName(ri) synthesizes "vrf-<name>"
// (pkg/rpm/rpm.go). A typo'd / nonexistent instance has no such kernel
// device, so the bind fails with ENODEV: the probe never sends a packet
// and the test silently HOLDS its state forever (never PASS, never FAIL),
// so any event-options / ip-monitoring policy keyed off it gets no
// failover signal. It fails safe (no false PASS), but the candidate
// config should have been rejected at commit so the operator sees the
// typo rather than a permanently dead probe.
//
// A forwarding instance is the same dead probe with a valid spelling:
// the daemon deliberately creates no VRF device for it
// (daemon_apply_interfaces.go skips VRF creation), so vrf-<name> never
// exists even though the instance does. destination-interface takes
// precedence over the VRF fallback in probeOpts, so a test that also
// pins destination-interface never binds vrf-<name> and is not dead —
// it is accepted even when its routing-instance names a forwarding
// instance. Without that pin the forwarding test is rejected naming
// the instance type, mirroring the WireGuard (#9909) and tunnel
// keepalive (#12520) forwarding rejections. Reserved names are refused
// earlier (#9622) and quarantined instances are absent from
// cfg.RoutingInstances, so both surface here as "does not exist".
//
// An EMPTY routing-instance means the default (master) context and is NOT
// scoped to a VRF device — it is always accepted. Only a non-empty name
// that does not match a configured instance, or matches a forwarding
// instance without a destination-interface pin, is the error. The configured-
// instance enumeration mirrors validateIPMonitoringStrict's preferred-route
// routing-instance check exactly (same cfg.RoutingInstances source, same
// empty-is-default handling, same "does not exist" error shape).
//
// Strict on commit / commit-check (hard reject so the typo is
// operator-visible); lenient on load / peer-sync (warn — #1960 no-brick;
// the runtime bind returns ENODEV for the same nonexistent or
// device-less instance, so a leniently-loaded test HOLDS state instead
// of actuating routes off a dead measurement). Mirrors
// validateRPMHTTPGetSchemeStrict.
func validateRPMRoutingInstanceStrict(cfg *Config) error {
	if cfg == nil || cfg.Services.RPM == nil {
		return nil
	}
	instances := make(map[string]*RoutingInstanceConfig)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			instances[ri.Name] = ri
		}
	}
	for _, probe := range cfg.Services.RPM.Probes {
		if probe == nil {
			continue
		}
		for _, test := range probe.Tests {
			if test == nil || test.RoutingInstance == "" {
				continue
			}
			ri, ok := instances[test.RoutingInstance]
			if !ok {
				return fmt.Errorf(
					"services rpm probe %q test %q: routing-instance %q does not exist "+
						"(the probe would bind a nonexistent vrf-%s device and never run)",
					probe.Name, test.Name, test.RoutingInstance, test.RoutingInstance)
			}
			if ri.InstanceType == "forwarding" && test.DestinationInterface == "" {
				return fmt.Errorf(
					"services rpm probe %q test %q: routing-instance %q is a forwarding instance with no VRF device "+
						"(the probe would bind a nonexistent vrf-%s device and never run); "+
						"use a virtual-router or vrf instance, or set destination-interface to pin the probe egress",
					probe.Name, test.Name, test.RoutingInstance, test.RoutingInstance)
			}
		}
	}
	return nil
}

// validateRPMDestinationInterfaceStrict rejects an RPM test whose
// `destination-interface` does not reference a usable configured interface or
// logical unit (or materialized loopback / bound IPsec secure-tunnel device)
// (#19339). Strict on commit / commit-check; lenient on load / peer-sync
// (warn — #1960 no-brick).
func validateRPMDestinationInterfaceStrict(cfg *Config) error {
	if cfg == nil || cfg.Services.RPM == nil {
		return nil
	}
	for _, probeName := range slices.Sorted(maps.Keys(cfg.Services.RPM.Probes)) {
		probe := cfg.Services.RPM.Probes[probeName]
		if probe == nil {
			continue
		}
		for _, testName := range slices.Sorted(maps.Keys(probe.Tests)) {
			test := probe.Tests[testName]
			if test == nil || test.DestinationInterface == "" {
				continue
			}
			if err := validateRPMDestinationInterfaceRef(cfg, probeName, testName, test.DestinationInterface); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRPMDestinationInterfaceRef(cfg *Config, probeName, testName, ref string) error {
	fail := func(msg string, args ...any) error {
		return fmt.Errorf("services rpm probe %q test %q: destination-interface %q "+msg,
			append([]any{probeName, testName, ref}, args...)...)
	}
	s := cfg.SplitInterfaceUnitRef(ref)
	if s.Base == "" {
		return fail("has empty interface base")
	}
	if IsLoopbackIngress(s.Base) {
		return fail("is a loopback interface and not a valid RPM egress interface")
	}
	if IsLogicalTunnelInterface(s.Base) {
		return fail("is a logical-tunnel (lt-*) interface with no kernel netdev; RPM probes cannot bind to it (#20122)")
	}
	if !s.HasUnit {
		if IsSecureTunnelIfName(s.Base) {
			if _, bound := cfg.SecureTunnelNetdevForRef(s.Base); bound {
				return nil
			}
			return fail("has no bare secure-tunnel binding")
		}
		if strings.EqualFold(s.Base, "irb") {
			return fail("must specify a configured IRB logical unit")
		}
		ifc, ok := LookupInterface(cfg, s.Base)
		if !ok || ifc == nil {
			return fail("does not exist under `interfaces`")
		}
		if ifc.RedundantParent != "" {
			return fail("is a redundant-ethernet member of %q", ifc.RedundantParent)
		}
		if u, ok := LookupUnit(ifc, 0); ok && u.VlanID == 0 && (u.Tunnel == nil || u.Tunnel.Name == "" || u.Tunnel.Name == LinuxIfName(s.Base)) {
			return nil
		}
		if ifc.Tunnel != nil && (ifc.Tunnel.Source != "" || ifc.Tunnel.Mode == TunnelModeWireGuard) {
			return nil
		}
		return fail("has no untagged bare kernel device; specify a configured logical unit")
	}
	unitNum, _, err := CanonicalLogicalUnit(s.UnitTok)
	if err != nil {
		return fail("has invalid logical unit %q", s.UnitTok)
	}
	if IsSecureTunnelIfName(s.Base) {
		if _, bound := cfg.SecureTunnelNetdevForRef(ref); bound {
			return nil
		}
		return fail("references unbound secure-tunnel unit")
	}
	stanzaKey, ifc, ok := LookupInterfaceByLinuxName(cfg, s.Base)
	if !ok || ifc == nil {
		return fail("references undeclared interface %q", s.Base)
	}
	if ifc.RedundantParent != "" {
		return fail("is a redundant-ethernet member of %q", ifc.RedundantParent)
	}
	if _, ok := LookupUnit(ifc, unitNum); ok {
		if IsLogicalTunnelInterface(stanzaKey) {
			return fail("is a logical-tunnel (lt-*) interface with no kernel netdev; RPM probes cannot bind to it (#20122)")
		}
		if stanzaKey == "irb" {
			bridges := IRBToBridge(cfg.BridgeDomains)
			if bridges[ref] == "" && bridges[s.Literal] == "" {
				return fail("is not bound to any bridge-domain routing-interface")
			}
		}
		return nil
	}
	if unitNum == 0 && ifc.Tunnel != nil && !ifc.AuthoredUnits && (ifc.Tunnel.Source != "" || ifc.Tunnel.Mode == TunnelModeWireGuard) {
		return nil
	}
	return fail("references undeclared logical unit %d on interface %q", unitNum, stanzaKey)
}

// validateRPMProbePinsStrict enforces the probe-pin band invariants
// (#1827 PR-1a): at most ProbeTableCount next-hop-pinned tests (one
// reserved kernel table each), and no routing-instance table ID may
// collide with the reserved probe table range 7000-7049.
func validateRPMProbePinsStrict(cfg *Config) error {
	pinned := 0
	if cfg.Services.RPM != nil {
		for _, probe := range cfg.Services.RPM.Probes {
			if probe == nil {
				continue
			}
			for _, test := range probe.Tests {
				if test != nil && test.NextHop != "" {
					pinned++
				}
			}
		}
	}
	if pinned > ProbeTableCount {
		return fmt.Errorf("services rpm: %d tests configure next-hop pinning, exceeding the reserved probe table band (%d tables %d-%d)",
			pinned, ProbeTableCount, ProbeTableBase, ProbeTableBase+ProbeTableCount-1)
	}
	if pinned > 0 {
		for _, ri := range cfg.RoutingInstances {
			if ri == nil {
				continue
			}
			if ri.TableID >= ProbeTableBase && ri.TableID < ProbeTableBase+ProbeTableCount {
				return fmt.Errorf("routing-instance %q table ID %d collides with the reserved RPM probe table range %d-%d",
					ri.Name, ri.TableID, ProbeTableBase, ProbeTableBase+ProbeTableCount-1)
			}
		}
	}
	return nil
}

func compileDHCPLocalServer(node *Node, dhcp *DHCPServerConfig, isV6 bool) error {
	var lsc *DHCPLocalServerConfig
	if isV6 {
		lsc = dhcp.DHCPv6LocalServer
	} else {
		lsc = dhcp.DHCPLocalServer
	}
	if lsc == nil {
		lsc = &DHCPLocalServerConfig{
			Groups: make(map[string]*DHCPServerGroup),
		}
		if isV6 {
			dhcp.DHCPv6LocalServer = lsc
		} else {
			dhcp.DHCPLocalServer = lsc
		}
	} else if lsc.Groups == nil {
		lsc.Groups = make(map[string]*DHCPServerGroup)
	}

	// #1387 + #2691 P1b (#2663 independent v4/v6 policy): the dynamic-dns block
	// is a server-level policy for THIS family. It can appear under
	// dhcp-local-server (v4) and/or dhcpv6-local-server (v6); each family's
	// block now compiles into its OWN typed field — DynamicDNS (v4) /
	// DynamicDNSv6 (v6) — so the two families keep INDEPENDENT
	// domain/server/TSIG/TTL/conflict-policy/source-binding. This replaces the
	// pre-P1b field-MERGE (mergeDHCPDynamicDNS), under which a v6 `domain`
	// silently filled an empty v4 field and a single shared struct could not
	// represent two different servers. mergeDHCPDynamicDNS composes multiple
	// same-family dynamic-dns blocks (repeated sibling dhcp-local-server /
	// dhcpv6-local-server stanzas or two-level brace-elided lines normalized
	// into sibling children under #18771).
	for _, ddnsNode := range node.FindChildren("dynamic-dns") {
		if ddns := compileDHCPDynamicDNS(ddnsNode); ddns != nil {
			if isV6 {
				dhcp.DynamicDNSv6 = mergeDHCPDynamicDNS(dhcp.DynamicDNSv6, ddns)
			} else {
				dhcp.DynamicDNS = mergeDHCPDynamicDNS(dhcp.DynamicDNS, ddns)
			}
		}
	}

	// #1387 (stale-lease-cleanup slice / Path S): the
	// expired-leases-processing block is GLOBAL to the family (Kea renders
	// it per Dhcp4/Dhcp6, never per-subnet), so it attaches to this
	// family's DHCPLocalServerConfig (lsc), NOT to a pool. v4 and v6 are
	// tuned independently. A truly empty/garbage block compiles to nil so
	// it neither forces reclamation on nor renders anything.
	// #7318: `dhcp-socket-type` is IPv4-ONLY — Kea's Dhcp6 has no raw mode and
	// already receives on UDP, so there is nothing for the leaf to select on
	// the v6 path. It is not modeled under dhcpv6-local-server, and the isV6
	// guard here means a hand-written v6 stanza cannot smuggle one in and have
	// it silently take effect on the v4 render.
	if !isV6 {
		// #2419/#6821 dual-shape. THREE spellings have to land on the same
		// value, and FindChild alone sees only the first two:
		//
		//	dhcp-local-server { dhcp-socket-type udp; }   -> child, Keys[1]
		//	dhcp-local-server { dhcp-socket-type { udp; } } -> child, Children[0]
		//	dhcp-local-server dhcp-socket-type udp;       -> packed onto THIS
		//	                                                node's own Keys
		//
		// In the third the leaf never becomes a child at all, so FindChild
		// returns nil and the operator's value is silently dropped.
		// packedBodyChildren expands the packed tail into the same synthetic
		// children the schema walker validates (which is why the schema node
		// sets packedTail: true — the gate and the compiler must move
		// together), and nodeVal then covers the first two.
		for _, prop := range packedBodyChildren(node, dhcpLocalServerSchemaNode()) {
			if len(prop.Keys) > 0 && prop.Keys[0] == "dhcp-socket-type" {
				lsc.SocketType = nodeVal(prop)
			}
		}
	}

	for _, elpNode := range node.FindChildren("expired-leases-processing") {
		if elp := compileDHCPExpiredLeases(elpNode); elp != nil {
			lsc.ExpiredLeases = mergeDHCPExpiredLeases(lsc.ExpiredLeases, elp)
		}
	}

	for _, groupInst := range namedInstances(node.FindChildren("group")) {
		group := lsc.Groups[groupInst.name]
		if group == nil {
			group = &DHCPServerGroup{Name: groupInst.name}
			lsc.Groups[group.Name] = group
		}

		for _, prop := range groupInst.node.Children {
			switch prop.Name() {
			case "interface":
				// #6696: read EVERY interface, not slot 0. `interface`
				// is an `args: 1, multi: true, valueList: true` leaf, so
				// the bracketed spelling — `interface [ ge-0/0/0.0
				// ge-0/0/1.0 ]`, the ordinary way to write a
				// multi-segment group — collapses the whole list onto
				// this ONE node's Keys (the #2419 contract) instead of
				// producing one sibling node per interface. The prior
				// nodeVal read kept Keys[1] alone, so the group served
				// only its FIRST interface and every later segment got
				// no leases at all — a failure that looks like a network
				// problem rather than a config one. Identical on the
				// strict commit path and the tolerant load path: the
				// failing axis is bracketed-vs-repeated-leaf, so a
				// bracket-authored group is narrowed at the ORIGINAL
				// commit and both cluster nodes agree on the wrong value.
				//
				// The tail is read from Keys ONLY. A per-interface Junos
				// MODIFIER (`interface ge-0/0/0.0 exclude`) is a modelled
				// CHILD of this leaf, so it parks in Children and cannot
				// be mistaken for an interface name here — which matters,
				// because these names go straight into Kea's
				// interfaces-config.interfaces and one Kea cannot bind
				// takes the whole DHCP server down. #16004: an `exclude`
				// child REMOVES its interface(s) from this group instead
				// of being silently ignored; other modifiers stay inert.
				group.Interfaces = append(group.Interfaces, dhcpGroupInterfaceValues(prop)...)
			case "pool":
				poolName := nodeVal(prop)
				if poolName != "" {
					// #15691: find-or-create. A repeated `pool <name>`
					// block, or one leaf per set line after SetPath
					// grouping, must merge into ONE pool — the pre-fix
					// code appended a fresh pool per node, so a compact
					// or split spelling produced several pools and the
					// strict gate then read an empty first one.
					var pool *DHCPPool
					for _, existing := range group.Pools {
						if existing.Name == poolName {
							pool = existing
							break
						}
					}
					if pool == nil {
						pool = &DHCPPool{Name: poolName}
						group.Pools = append(group.Pools, pool)
					}
					poolChildren := prop.Children
					if len(prop.Keys) < 2 && len(prop.Children) > 0 {
						poolChildren = prop.Children[0].Children
					}
					// #15691: a compact pool line (`pool p1 subnet ...
					// router ...;`) packs its leaves onto prop's own
					// tail or nests them under the first leaf. Expand
					// with the live pool schema so every packed leaf
					// becomes a sibling this loop reads; braced and
					// flat-set shapes are already siblings and pass
					// through unchanged.
					// packedBodyChildren returns the node's own
					// Children when there is no packed tail, so this
					// is safe for braced and flat-set shapes; the
					// nested-run expansion then hoists any leaf a
					// compact line nested under the first leaf.
					poolChildren = packedBodyChildren(prop, dhcpPoolSchema15691(isV6))
					poolChildren = expandRunChildren9235(poolChildren, dhcpPoolSchema15691(isV6))
					for _, pp := range poolChildren {
						switch pp.Name() {
						case "address-range":
							// #15691: every range spelling — packed
							// `low <ip> high <ip>` in either order, the
							// two-line set pair (one bound per node),
							// and braced child leaves. The pre-fix
							// len>=5 packed check dropped the last two.
							applyDHCPAddressRange15691(pool, pp)
						case "subnet":
							pool.Subnet = nodeVal(pp)
						case "router":
							pool.Router = nodeVal(pp)
						case "dns-server":
							// #6696: read EVERY resolver, not slot 0.
							// Same class as `group interface` above —
							// `dns-server [ 192.0.2.53 198.51.100.53 ]`
							// collapses onto this one node's Keys, and
							// the prior nodeVal read handed clients ONE
							// resolver where two were configured, so the
							// redundancy the operator wrote was simply
							// absent (the RA RDNSS shape). The leaf is
							// modelled `multi: true` with
							// ValidateIPAddress, so every element of the
							// widened list is checked at commit rather
							// than only the first.
							pool.DNSServers = append(pool.DNSServers, firewallMatchValues(pp)...)
						case "lease-time":
							if v := nodeVal(pp); v != "" {
								if n, err := strconv.Atoi(v); err == nil {
									pool.LeaseTime = n
								}
							}
						case "domain-name":
							pool.Domain = nodeVal(pp)
						case "static-binding":
							// #2243: fixed/reserved host bindings. Dual-AST:
							// hierarchical `static-binding <mac> { fixed-address
							// <ip>; host-name <n>; }` packs the MAC into Keys[1]
							// (namedInstances picks it up directly); a flat-set
							// `static-binding <mac> fixed-address <ip>` lands the
							// MAC in Keys[1] too. A bare `static-binding { <mac> {
							// ... } }` block nests the MAC one level down, which
							// namedInstances also handles. Each instance's leaves
							// (fixed-address / host-name) are the instance node's
							// children in both shapes.
							for _, sbInst := range namedInstances([]*Node{pp}) {
								sb := &DHCPStaticBinding{MACAddress: sbInst.name}
								// #9235: `static-binding <mac> fixed-address <ip>
								// host-name <n>` nests host-name under
								// fixed-address, so this loop read the address and
								// dropped the name. Lenient path only.
								for _, leaf := range expandRunChildren9235(sbInst.node.Children, dhcpStaticBindingSchema9235()) {
									switch leaf.Name() {
									case "fixed-address":
										sb.FixedAddress = nodeVal(leaf)
									case "host-name":
										sb.HostName = nodeVal(leaf)
									}
								}
								pool.StaticBindings = append(pool.StaticBindings, sb)
							}
						}
					}
				}
			}
		}

		lsc.Groups[group.Name] = group
	}
	return nil
}

// mergeDHCPDynamicDNS merges a freshly-compiled dynamic-dns block (src)
// into the existing one (dst), field-by-field, so a partial block under the
// second family does not clobber settings the first family established
// (#1387). dst may be nil (first family seen). A field set in EITHER block
// wins: for strings/ttl, a non-zero src value fills an empty dst field (dst
// keeps its own non-zero value — first-family-wins on a genuine conflict,
// matching compileDHCPDynamicDNS's first-value-wins intra-block rule). The
// presence-only Enabled flag LATCHES: once any family enables DDNS it stays
// enabled (a partial second block can never flip it false). src is non-nil
// (compileDHCPDynamicDNS returned a real block).
func mergeDHCPDynamicDNS(dst, src *DHCPDynamicDNSConfig) *DHCPDynamicDNSConfig {
	if dst == nil {
		return src
	}
	dst.Enabled = dst.Enabled || src.Enabled
	if dst.Domain == "" {
		dst.Domain = src.Domain
	}
	dst.RFC2136Endpoint.MergeFrom(src.RFC2136Endpoint)
	if dst.HostnameSource == "" {
		dst.HostnameSource = src.HostnameSource
	}
	if dst.ConflictPolicy == "" {
		dst.ConflictPolicy = src.ConflictPolicy
	}
	if dst.Backend == "" {
		dst.Backend = src.Backend
	}
	if dst.TTLSeconds == 0 {
		dst.TTLSeconds = src.TTLSeconds
	}
	return dst
}

// mergeDHCPExpiredLeases merges a freshly-compiled expired-leases-processing
// block (src) into the existing one (dst), field-by-field, so repeated
// elided or sibling expired-leases-processing stanzas under one family compose
// without losing earlier fields or explicit-zero cap settings (#18771).
func mergeDHCPExpiredLeases(dst, src *DHCPExpiredLeasesConfig) *DHCPExpiredLeasesConfig {
	if dst == nil {
		return src
	}
	dst.Enabled = dst.Enabled || src.Enabled
	if dst.ReclaimTimerWait == 0 {
		dst.ReclaimTimerWait = src.ReclaimTimerWait
	}
	if dst.FlushReclaimedTimerWait == 0 {
		dst.FlushReclaimedTimerWait = src.FlushReclaimedTimerWait
	}
	if dst.HoldReclaimedTime == 0 {
		dst.HoldReclaimedTime = src.HoldReclaimedTime
	}
	if !dst.MaxReclaimLeasesSet && src.MaxReclaimLeasesSet {
		dst.MaxReclaimLeases = src.MaxReclaimLeases
		dst.MaxReclaimLeasesSet = true
	}
	if !dst.MaxReclaimTimeSet && src.MaxReclaimTimeSet {
		dst.MaxReclaimTime = src.MaxReclaimTime
		dst.MaxReclaimTimeSet = true
	}
	if dst.UnwarnedReclaimCycles == 0 {
		dst.UnwarnedReclaimCycles = src.UnwarnedReclaimCycles
	}
	return dst
}

// dhcpDDNSStringProps are the dynamic-dns leaves that carry a string
// value (everything except the valueless `enable` flag and the integer
// `ttl`). Used by compileDHCPDynamicDNS's internal subtree walker to
// recognize a "<leaf> <value>" pair at any depth regardless of the AST
// shape.
var dhcpDDNSStringProps = map[string]bool{
	"domain":          true,
	"forward-zone":    true,
	"reverse-zone":    true,
	"hostname-source": true,
	"conflict-policy": true,
	"backend":         true,
	"update-server":   true,
	"tsig-key":        true,
	"tsig-algorithm":  true,
	"tsig-secret":     true,
	// #2691 P1b / #2665 source-binding leaves (per-family transport scoping).
	"source-address":        true,
	"destination-interface": true,
	"routing-instance":      true,
}

// compileDHCPDynamicDNS converts a parsed `dynamic-dns` subtree into a
// typed *DHCPDynamicDNSConfig (#1387). It handles BOTH the hierarchical
// shape (`dynamic-dns { enable; ttl 300; domain corp.example.com; }`,
// each leaf a separate child node) and the flat-set shape
// (`set ... dynamic-dns ttl 300`, where SetPath may pack trailing
// property tokens into a single leaf node's Keys). Returns nil for a
// truly empty block so an empty/garbage stanza does not force DDNS on;
// the runtime keys "configured" on a non-nil block AND Enabled.
func compileDHCPDynamicDNS(node *Node) *DHCPDynamicDNSConfig {
	d := &DHCPDynamicDNSConfig{}
	props := map[string]string{}
	enabled := false

	// Expand any packed tail through packedBodyChildren (the same schema-driven
	// splitter SchemaValidate uses for packedTail containers, #6821) so the
	// compiler and gate agree identically: a bailed/unmodeled tail is never
	// compiled. First value wins so a later re-set within one block cannot
	// clobber an earlier one.
	ddnsSchema := dhcpDynamicDNSSchema()
	for _, c := range expandRunChildren9235(packedBodyChildren(node, ddnsSchema), ddnsSchema) {
		if c == nil || len(c.Keys) == 0 {
			continue
		}
		k := c.Name()
		switch {
		case k == "enable":
			enabled = true
		case k == "require-tsig":
			props["require-tsig"] = "true"
		case k == "ttl" || dhcpDDNSStringProps[k]:
			if v := nodeVal(c); v != "" {
				if _, ok := props[k]; !ok {
					props[k] = v
				}
			}
		}
	}

	d.Enabled = enabled
	d.Domain = props["domain"]
	d.HostnameSource = props["hostname-source"]
	d.ConflictPolicy = props["conflict-policy"]
	d.Backend = props["backend"]
	d.RFC2136Endpoint = compileRFC2136Endpoint(props)
	if v := props["ttl"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			d.TTLSeconds = n
		}
	}

	// Empty block -> treat as absent (no DDNS). A block with only
	// `enable` is meaningful (defaults apply), so check the union.
	// #17237: endpoint emptiness is the shared IsZero(), so a zone-only
	// block (forward-zone/reverse-zone) is kept, not discarded to inherit
	// the other family's policy.
	if !d.Enabled && d.Domain == "" && d.HostnameSource == "" &&
		d.ConflictPolicy == "" && d.Backend == "" && d.RFC2136Endpoint.IsZero() && d.TTLSeconds == 0 {
		return nil
	}
	return d
}

// dhcpExpiredLeasesIntProps are the integer-valued expired-leases-processing
// leaves (everything except the valueless `enable` flag). Used by
// compileDHCPExpiredLeases's subtree walker to recognize a "<leaf> <value>"
// pair at any depth regardless of the AST shape.
var dhcpExpiredLeasesIntProps = map[string]bool{
	"reclaim-timer":   true,
	"flush-timer":     true,
	"hold-time":       true,
	"max-leases":      true,
	"max-time":        true,
	"unwarned-cycles": true,
}

// compileDHCPExpiredLeases converts a parsed `expired-leases-processing`
// subtree into a typed *DHCPExpiredLeasesConfig (#1387 stale-lease-cleanup
// slice). Like compileDHCPDynamicDNS it handles BOTH the hierarchical
// shape (`expired-leases-processing { enable; reclaim-timer 10; }`, each
// leaf a separate child node) and the flat-set shape
// (`set ... expired-leases-processing reclaim-timer 10`, where SetPath may
// pack trailing property tokens into a single leaf node's Keys). First
// value wins so a later malformed re-set cannot clobber a good one.
//
// Returns nil for a truly empty/garbage block so an empty stanza neither
// forces reclamation on nor renders anything (closing the
// empty-tree-compiles-non-nil trap). The set/unset distinction for the
// cap knobs (max-leases / max-time) is preserved into the model: 0 is a
// MEANINGFUL Kea value (unlimited) that must render distinctly from unset
// (invariant H2), so a *Set bool latches when the operator supplies the
// key.
func compileDHCPExpiredLeases(node *Node) *DHCPExpiredLeasesConfig {
	c := &DHCPExpiredLeasesConfig{}
	props := map[string]string{}
	enabled := false

	// Expand any packed tail through packedBodyChildren (the same schema-driven
	// splitter SchemaValidate uses for packedTail containers, #6821) so a
	// bailed/unmodeled tail is never compiled. First value wins within a block.
	elpSchema := dhcpExpiredLeasesSchema()
	for _, ch := range expandRunChildren9235(packedBodyChildren(node, elpSchema), elpSchema) {
		if ch == nil || len(ch.Keys) == 0 {
			continue
		}
		k := ch.Name()
		switch {
		case k == "enable":
			enabled = true
		case dhcpExpiredLeasesIntProps[k]:
			if v := nodeVal(ch); v != "" {
				if _, ok := props[k]; !ok {
					props[k] = v
				}
			}
		}
	}

	c.Enabled = enabled
	// parseInt sets the field from a decimal prop value when present and
	// well-formed, returning whether the key was present at all (so the
	// caller can distinguish a configured 0 from an unset key for the cap
	// knobs). A garbage value is treated as unset for that field.
	parseInt := func(key string, dst *int) bool {
		v, present := props[key]
		if !present {
			return false
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return false
		}
		*dst = n
		return true
	}
	parseInt("reclaim-timer", &c.ReclaimTimerWait)
	parseInt("flush-timer", &c.FlushReclaimedTimerWait)
	parseInt("hold-time", &c.HoldReclaimedTime)
	c.MaxReclaimLeasesSet = parseInt("max-leases", &c.MaxReclaimLeases)
	c.MaxReclaimTimeSet = parseInt("max-time", &c.MaxReclaimTime)
	parseInt("unwarned-cycles", &c.UnwarnedReclaimCycles)

	// Empty block -> treat as absent (no reclamation block rendered). A
	// block with only `enable` is meaningful (Kea reads {} as "defaults"),
	// so check the union of enable + any configured field.
	if !c.Enabled && c.ReclaimTimerWait == 0 && c.FlushReclaimedTimerWait == 0 &&
		c.HoldReclaimedTime == 0 && !c.MaxReclaimLeasesSet && !c.MaxReclaimTimeSet &&
		c.UnwarnedReclaimCycles == 0 {
		return nil
	}
	return c
}

func compileDynamicAddress(node *Node, sec *SecurityConfig) error {
	if sec.DynamicAddress.FeedServers == nil {
		sec.DynamicAddress.FeedServers = make(map[string]*FeedServer)
	}
	if sec.DynamicAddress.AddressBindings == nil {
		sec.DynamicAddress.AddressBindings = make(map[string]*AddressBinding)
	}

	for _, inst := range namedInstances(node.FindChildren("feed-server")) {
		// #8436: FIND-OR-CREATE, not construct-and-overwrite. Two hierarchical
		// blocks with one name are ONE object in Junos, and the flat-set
		// spelling already merges them; constructing a fresh value per block
		// made the LAST block win and silently discarded the first's
		// configuration. Silently, because there is no commit gate on this
		// container — reachable through a hierarchical file, `load merge` or
		// `load override`, not through `set`.
		//
		// Merging is safe field-by-field for the same reason as the other
		// sites in this family: every scalar is assigned inside a
		// `switch prop.Name()` arm, so a block that does not mention a leaf
		// never reaches its assignment and cannot reset it, and the slice
		// fields append rather than replace.
		fs, found := sec.DynamicAddress.FeedServers[inst.name]
		if !found || fs == nil {
			fs = &FeedServer{Name: inst.name}
		}

		// #9792: a packed one-line run reaches this reader on the lenient path
		// (Store.Load / Store.SyncApply); expand it as #9235 does. Lenient path only.
		feedServerSchema := feedServerSchema9792()
		// Compile the same three compact shrink-guard leaves the schema walker
		// validates; legacy feed-server key tails remain intentionally unchanged.
		inlineProps := dynamicAddressShrinkGuardCompactProps(instanceValueTail(inst.node, inst.name))
		props := append(inlineProps, expandResolvingRuns9792(inst.node.Children, feedServerSchema)...)
		for _, prop := range props {
			switch prop.Name() {
			case "url":
				fs.URL = nodeVal(prop)
			case "hostname":
				fs.Hostname = nodeVal(prop)
			case "update-interval":
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						fs.UpdateInterval = n
					}
				}
			case "hold-interval":
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						fs.HoldInterval = n
					}
				}
			case "shrink-guard-min-old-count":
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						fs.ShrinkGuardMinOldCount = n
					}
				}
			case "shrink-guard-min-retain-percent":
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						fs.ShrinkGuardMinRetainPercent = n
					}
				}
			case "shrink-guard-min-drop":
				if v := nodeVal(prop); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						fs.ShrinkGuardMinDrop = n
					}
				}
			case "allow-destination":
				// #16656: multi leaf — repeated statements and bracketed
				// lists both land here; accumulate every value token.
				for _, k := range prop.Keys[1:] {
					if k != "" {
						fs.AllowedDestinationPrefixes = append(fs.AllowedDestinationPrefixes, k)
					}
				}
				for _, vn := range prop.Children {
					if vn.IsLeaf && len(vn.Keys) >= 1 && vn.Keys[0] != "" {
						fs.AllowedDestinationPrefixes = append(fs.AllowedDestinationPrefixes, vn.Keys[0])
					}
				}
			case "feed-name":
				appendFeedEntry := func(entry FeedEntry) {
					// #15682: upsert by feed name within this server. A
					// bare `feed-name <feed>` (held in fs.FeedName or as a
					// path-less entry) later refined with `path <path>`,
					// and a path re-stated across merged blocks, are the
					// SAME feed: update its path, never append a duplicate
					// FeedEntry that the strict uniqueness gate would
					// self-reject and the lenient feeds.Manager path would
					// resolve to the path-less first entry.
					if fs.FeedName == entry.Name {
						fs.FeedName = ""
						if entry.Path == "" {
							if len(fs.FeedEntries) == 0 {
								// Still a single bare feed: keep the
								// single-feed FeedName representation.
								fs.FeedName = entry.Name
							}
							return
						}
						// fall through: promote the bare feed to an entry
					} else if fs.FeedName != "" {
						fs.FeedEntries = append(fs.FeedEntries, FeedEntry{Name: fs.FeedName})
						fs.FeedName = ""
					}
					for i := range fs.FeedEntries {
						if fs.FeedEntries[i].Name == entry.Name {
							if entry.Path != "" {
								fs.FeedEntries[i].Path = entry.Path
							}
							return
						}
					}
					fs.FeedEntries = append(fs.FeedEntries, entry)
				}
				if len(prop.Children) == 0 {
					name := nodeVal(prop)
					if name != "" {
						if len(fs.FeedEntries) == 0 && fs.FeedName == "" {
							fs.FeedName = name
						} else {
							appendFeedEntry(FeedEntry{Name: name})
						}
					}
					break
				}

				if len(prop.Keys) < 2 {
					// A peeled feed-name container has named feed children;
					// the enclosing leaf carries the keyword but no value.
					for _, feed := range prop.Children {
						if feed.Name() == "path" {
							continue // a value child, not a named feed
						}
						entry := FeedEntry{Name: feed.Name()}
						for _, path := range feed.Children {
							if path.Name() == "path" {
								entry.Path = nodeVal(path)
							}
						}
						if entry.Name != "" {
							appendFeedEntry(entry)
						}
					}
					break
				}

				fnName := nodeVal(prop)
				entry := FeedEntry{Name: fnName}
				for _, path := range prop.Children {
					if path.Name() == "path" {
						entry.Path = nodeVal(path)
					}
				}
				appendFeedEntry(entry)
			}
		}

		sec.DynamicAddress.FeedServers[fs.Name] = fs
	}

	for _, inst := range namedInstances(node.FindChildren("address-name")) {
		ab, found := sec.DynamicAddress.AddressBindings[inst.name]
		if !found || ab == nil {
			ab = &AddressBinding{Name: inst.name}
		}
		// #9689: every `profile` statement, not the first. Two sibling statements
		// (`profile feed-name f; profile fail-mode drop;`) leave two profile nodes,
		// and FindChild returned only the first, silently dropping the second
		// leaf on a commit that reports success.
		for _, profile := range inst.node.FindChildren("profile") {
			// #9689: split a packed or nested one-line run (see
			// dynamicAddressProfileSchema9689) before matching leaves by name.
			for _, c := range hoistAndSplitRun8939(profile.Children, dynamicAddressProfileSchema9689()) {
				switch c.Name() {
				case "feed-name":
					if fn := nodeVal(c); fn != "" {
						// #15682: dedup before appending; repeated
						// profile blocks / re-statements name the same
						// feed once.
						found := false
						for _, existing := range ab.FeedNames {
							if existing == fn {
								found = true
								break
							}
						}
						if !found {
							ab.FeedNames = append(ab.FeedNames, fn)
						}
					}
				case "fail-mode":
					// #9689: retain (default) or drop.
					ab.FailMode = nodeVal(c)
				}
			}
		}
		sec.DynamicAddress.AddressBindings[ab.Name] = ab
	}

	return nil
}

func compileServices(node *Node, svc *ServicesConfig, warnings *[]string) error {
	return compileServicesWithIndex(node, svc, warnings, nil)
}

func compileServicesWithIndex(node *Node, svc *ServicesConfig, warnings *[]string, lbIdx *lbCompileIndex) error {
	for _, fmNode := range node.FindChildren("flow-monitoring") {
		if err := compileFlowMonitoring(fmNode, svc); err != nil {
			return err
		}
	}
	for _, rpmNode := range node.FindChildren("rpm") {
		if err := compileRPM(rpmNode, svc); err != nil {
			return err
		}
	}
	for _, ipmNode := range node.FindChildren("ip-monitoring") {
		if err := compileIPMonitoring(ipmNode, svc); err != nil {
			return err
		}
	}
	for _, lbNode := range node.FindChildren("load-balancer") {
		if err := compileLoadBalancerWithIndex(lbNode, svc, lbIdx); err != nil {
			return err
		}
	}
	for _, geoNode := range node.FindChildren("geoip") {
		if err := compileGeoIP(geoNode, svc); err != nil {
			return err
		}
	}
	if len(node.Keys) > 1 && node.Keys[1] == "geoip" {
		synth := &Node{
			Keys:     node.Keys[1:],
			Children: node.Children,
		}
		if err := compileGeoIP(synth, svc); err != nil {
			return err
		}
	}
	for _, tsNode := range node.FindChildren("tailscale") {
		if err := compileTailscale(tsNode, &svc.Tailscale, "ts0"); err != nil {
			return err
		}
	}
	// #18849/#19583: compile `services application-identification` presence,
	// L7 DPI budget options, and custom L7 application signature overlays.
	compileServicesAppID(node, svc)
	if warnings != nil {
		*warnings = append(*warnings, userIdentificationWarnings("services", node)...)
		old := servicesAcceptedOnlyWarnings(node)
		for _, w := range old {
			dup := false
			for _, existing := range *warnings {
				if existing == w {
					dup = true
					break
				}
			}
			if !dup {
				*warnings = append(*warnings, w)
			}
		}
	}
	return nil
}

// userIdentificationStanzas is the Junos user-identification sub-stanza set
// shared by the `services` and `security` spellings (#15655 V15-04).
var userIdentificationStanzas = map[string]bool{
	"active-directory-access":    true,
	"identity-management":        true,
	"local-authentication-table": true,
	"device-information":         true,
	"authentication-source":      true,
}

// userIdentificationWarnings returns deduplicated accepted-only warnings for
// user-identification under the given root ("services" or "security"). It
// collects stanzas across ALL sibling nodes (flat `set` produces one child
// per line) before emitting, so duplicates collapse and the generic fallback
// fires only when no known stanza was named — never alongside specific ones.
// Detection is shared with the #16078 status record
// (userIdentificationStanzasIn) so the warning and the `show` inert marker
// can never disagree about which stanzas a config carries.
func userIdentificationWarnings(root string, node *Node) []string {
	if node == nil {
		return nil
	}
	stanzas, present := userIdentificationPresent(node)
	if !present {
		return nil
	}
	if len(stanzas) == 0 {
		return []string{fmt.Sprintf(
			"%s user-identification configured but accepted-only — xpf does not implement identity-based policy mapping, so the stanza has no runtime effect (#10947)", root)}
	}
	warnings := make([]string, 0, len(stanzas))
	for _, stanza := range stanzas {
		warnings = append(warnings, fmt.Sprintf(
			"%s user-identification %s configured but accepted-only — xpf does not implement user-identification and this stanza has no runtime effect (#10947)",
			root, stanza))
	}
	return warnings
}

// servicesAcceptedOnlyWarnings keeps unimplemented Junos service stanzas visible
// without implying that xpf applies them. The raw config tree remains the
// source for display and persistence; these stanzas have no runtime effect.
func servicesAcceptedOnlyWarnings(node *Node) []string {
	if node == nil {
		return nil
	}
	if len(node.Keys) > 1 && node.Keys[1] == "application-identification" {
		// #18849/#16079: packed `services application-identification { … }`
		// keeps "application-identification" on the services node's own Keys
		// because the compact normalizer declines attaching an elided body to
		// this zero-argument flag leaf (#15139). Forward the shifted view so
		// child-named #16079 advisories match the braced spelling, and do not
		// scan its body children as direct `services` stanzas.
		return servicesNamedAcceptedOnlyWarnings(&Node{
			Keys:     node.Keys[1:],
			Children: node.Children,
		})
	}
	var warnings []string
	warnings = append(warnings, userIdentificationWarnings("services", node)...)
	seenSSLProxyProfiles := make(map[string]struct{})
	seenNamed := make(map[string]struct{})
	for _, child := range node.Children {
		if child.Name() == "ssl" {
			warnings = append(warnings, servicesSSLProxyWarnings(child, seenSSLProxyProfiles)...)
		}
		for _, w := range servicesNamedAcceptedOnlyWarnings(child) {
			if _, ok := seenNamed[w]; ok {
				continue
			}
			seenNamed[w] = struct{}{}
			warnings = append(warnings, w)
		}
	}
	return warnings
}

// servicesNamedAcceptedOnlyWarnings returns one child-named accepted-only
// warning per configured UTM/AppID/ETI child under a single direct child of
// `services` (#16079 UTM-01 + SEC2-01). The open-world services schema
// (schemaServices) accepts these Junos stanzas, but xpf has no
// security-intelligence, advanced-anti-malware/ETI, or L7 AppID engine
// behind them: security-intelligence/anti-malware profiles and SSL
// initiation/termination profiles are never consumed, and the
// application-identification children named in
// docs/services-application-identification.md ("accepted with NO runtime
// effect") are dropped by compileServices, which reads only the stanza's
// presence. Naming each child — profile name where the grammar carries
// one — keeps an operator from believing UTM/AppID protection is active,
// matching the SSL-proxy sibling (#10984). Unknown
// application-identification children are not named: a warning must not
// fabricate a Junos grammar xpf has not verified.
func servicesNamedAcceptedOnlyWarnings(child *Node) []string {
	switch child.Name() {
	case "security-intelligence", "advanced-anti-malware":
		family := child.Name()
		var warnings []string
		seen := make(map[string]struct{})
		emit := func(w string) {
			if _, ok := seen[w]; !ok {
				seen[w] = struct{}{}
				warnings = append(warnings, w)
			}
		}
		// Bare stanza (presence only, no child named): `set services
		// security-intelligence` / an empty hierarchical block.
		if len(child.Keys) <= 1 && len(child.Children) == 0 {
			emit(fmt.Sprintf(
				"services %s configured but accepted-only — xpf does not implement %s, so this stanza has no runtime effect (#16079)",
				family, family))
			return warnings
		}
		// Flat-set spelling packs the whole path onto Keys:
		// [security-intelligence profile <name> ...]. Name the profile, or
		// the first sub-stanza when no profile is present.
		if len(child.Keys) > 1 {
			if child.Keys[1] == "profile" && len(child.Keys) > 2 {
				emit(fmt.Sprintf(
					"services %s profile %q configured but accepted-only — xpf does not implement %s, so this profile has no runtime effect (#16079)",
					family, child.Keys[2], family))
			} else {
				emit(fmt.Sprintf(
					"services %s %s configured but accepted-only — xpf does not implement %s, so this stanza has no runtime effect (#16079)",
					family, child.Keys[1], family))
			}
			return warnings
		}
		// Hierarchical spelling: name each profile, else each child stanza.
		for _, sub := range child.Children {
			if sub.Name() == "profile" && len(sub.Keys) > 1 {
				emit(fmt.Sprintf(
					"services %s profile %q configured but accepted-only — xpf does not implement %s, so this profile has no runtime effect (#16079)",
					family, sub.Keys[1], family))
			} else {
				emit(fmt.Sprintf(
					"services %s %s configured but accepted-only — xpf does not implement %s, so this stanza has no runtime effect (#16079)",
					family, sub.Name(), family))
			}
		}
		return warnings
	case "application-identification":
		// Unimplemented Junos sub-stanzas (`download`, `application-system-cache`,
		// `no-application-system-cache`, `statistics`, ...) stay accepted-only
		// with #16079 warnings; #19583 DPI budget/custom-app children are
		// compiled and do not emit accepted-only warnings.
		var warnings []string
		seen := make(map[string]struct{})
		emit := func(name string) {
			if isImplementedAppIDChild(name) {
				return
			}
			if _, ok := seen[name]; ok {
				return
			}
			seen[name] = struct{}{}
			warnings = append(warnings, fmt.Sprintf(
				"services application-identification %s configured but accepted-only — xpf does not implement this sub-stanza, so this child has no runtime effect (#16079)",
				name))
		}
		if len(child.Keys) > 1 {
			emit(child.Keys[1])
		}
		for _, sub := range child.Children {
			emit(sub.Name())
		}
		return warnings
	case "ssl":
		// ETI rider: `ssl initiation` / `ssl termination` profiles beside
		// the `ssl proxy` profiles #10984 already names. A bare `ssl`
		// stanza, `ssl proxy` without `profile`, and unknown ssl children
		// stay silent rather than fabricating a warning.
		var warnings []string
		seen := make(map[string]struct{})
		var visit func(current *Node, path []string)
		visit = func(current *Node, path []string) {
			if current == nil {
				return
			}
			path = append(path, current.Keys...)
			for i := 0; i+3 < len(path); i++ {
				if path[i] != "ssl" ||
					(path[i+1] != "initiation" && path[i+1] != "termination") ||
					path[i+2] != "profile" {
					continue
				}
				key := path[i+1] + "\x00" + path[i+3]
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				warnings = append(warnings, fmt.Sprintf(
					"services ssl %s profile %q configured but accepted-only — xpf does not implement SSL %s processing, so this profile has no runtime effect (#16079)",
					path[i+1], path[i+3], path[i+1]))
			}
			for _, c := range current.Children {
				visit(c, path)
			}
		}
		visit(child, nil)
		return warnings
	}
	return nil
}

// servicesSSLProxyWarnings reports named SSL proxy profiles that remain in
// the displayed configuration but have no implementation in xpf.
func servicesSSLProxyWarnings(node *Node, seen map[string]struct{}) []string {
	var path []string
	var warnings []string
	var visit func(*Node)
	visit = func(current *Node) {
		if current == nil {
			return
		}
		pathLen := len(path)
		path = append(path, current.Keys...)
		for i := 0; i+3 < len(path); i++ {
			if path[i] != "ssl" || path[i+1] != "proxy" || path[i+2] != "profile" {
				continue
			}
			name := path[i+3]
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			warnings = append(warnings, fmt.Sprintf(
				"services ssl proxy profile %q configured but accepted-only — xpf does not implement SSL proxy processing, so this profile has no runtime effect (#10984)",
				name))
		}
		for _, child := range current.Children {
			visit(child)
		}
		path = path[:pathLen]
	}
	visit(node)
	return warnings
}

// compileIPMonitoring parses `services ip-monitoring` (#1827 PR-1b).
// Both AST shapes are handled: hierarchical blocks and flat-set replay.
// Two set lines for the same (routing-instance, route) merge into one
// PreferredRoute (next-hop + preferred-metric arrive on separate lines).
//
// #15705: repeated `policy <name>` blocks (hierarchical duplicates, or a
// second `ip-monitoring` root) merge by the same rule. The route map is
// seeded from the existing policy's PreferredRoutes — keyed by
// (routing-instance, canonical destination) — before the new block is
// compiled, so a block carrying only `preferred-metric` refines the
// route the earlier block created instead of minting a metric-only
// duplicate that strict validation rejects for its empty next-hop, and
// a restated attribute (next-hop) overwrites per-field, last writer
// wins, instead of losing to the first entry downstream. The
// destination key is canonical (staticRouteMergeKey: masked, family-
// preserving) so `0.0.0.1/0` and `0.0.0.0/0` are one route.
func compileIPMonitoring(node *Node, svc *ServicesConfig) error {
	cfg := svc.IPMonitoring
	if cfg == nil {
		cfg = &IPMonitoringConfig{Policies: make(map[string]*IPMonitoringPolicy)}
	}
	if cfg.Policies == nil {
		cfg.Policies = make(map[string]*IPMonitoringPolicy)
	}

	for _, polInst := range namedInstances(node.FindChildren("policy")) {
		pol := &IPMonitoringPolicy{Name: polInst.name}
		routes := make(map[string]*PreferredRoute)
		var order []string
		if existing := cfg.Policies[pol.Name]; existing != nil {
			for _, pr := range existing.PreferredRoutes {
				if pr == nil {
					continue
				}
				key := pr.RoutingInstance + "|" + staticRouteMergeKey(pr.Destination)
				if _, dup := routes[key]; dup {
					continue // first spelling wins for a legacy duplicate
				}
				routes[key] = pr
				order = append(order, key)
			}
		}

		for _, prop := range polInst.node.Children {
			switch prop.Name() {
			case "match":
				// `match { rpm-probe X; }` or inline `match rpm-probe X;`
				if len(prop.Keys) >= 3 && prop.Keys[1] == "rpm-probe" {
					pol.MatchRPMProbe = prop.Keys[2]
				}
				if c := prop.FindChild("rpm-probe"); c != nil {
					if v := nodeVal(c); v != "" {
						pol.MatchRPMProbe = v
					}
				}
			case "then":
				for _, prNode := range prop.FindChildren("preferred-route") {
					if err := compilePreferredRoutes(prNode, "", pol.Name, routes, &order); err != nil {
						return err
					}
					for _, riInst := range namedInstances(prNode.FindChildren("routing-instance")) {
						if err := compilePreferredRoutes(riInst.node, riInst.name, pol.Name, routes, &order); err != nil {
							return err
						}
					}
				}
			case "hold-down":
				if v := nodeVal(prop); v != "" {
					n, err := strconv.Atoi(v)
					if err != nil || n < 0 {
						return fmt.Errorf("services ip-monitoring policy %q hold-down: invalid value %q", pol.Name, v)
					}
					pol.HoldDownSecs = n
				}
			}
		}

		for _, key := range order {
			pol.PreferredRoutes = append(pol.PreferredRoutes, routes[key])
		}
		existing := cfg.Policies[pol.Name]
		if existing == nil {
			cfg.Policies[pol.Name] = pol
			continue
		}
		if pol.MatchRPMProbe != "" {
			existing.MatchRPMProbe = pol.MatchRPMProbe
		}
		if pol.HoldDownSecs != 0 {
			existing.HoldDownSecs = pol.HoldDownSecs
		}
		existing.PreferredRoutes = pol.PreferredRoutes
	}
	svc.IPMonitoring = cfg
	return nil
}

// compilePreferredRoutes collects `route <cidr> { next-hop X;
// preferred-metric N; }` children of a preferred-route (or its
// routing-instance sub-block), merging repeated lines for the same
// destination. The map key is the canonical destination
// (staticRouteMergeKey) so a route seeded by an earlier block under a
// host-bit spelling (`0.0.0.1/0`) is refined by a later block that
// spells the mask-aligned prefix (`0.0.0.0/0`) instead of duplicated
// (#15705); the stored Destination keeps its first spelling.
func compilePreferredRoutes(node *Node, ri, polName string, routes map[string]*PreferredRoute, order *[]string) error {
	for _, rInst := range namedInstances(node.FindChildren("route")) {
		key := ri + "|" + staticRouteMergeKey(rInst.name)
		r := routes[key]
		if r == nil {
			r = &PreferredRoute{RoutingInstance: ri, Destination: rInst.name}
			routes[key] = r
			*order = append(*order, key)
		}
		setMetric := func(v string) error {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return fmt.Errorf("services ip-monitoring policy %q route %s preferred-metric: invalid value %q",
					polName, r.Destination, v)
			}
			r.PreferredMetric = n
			return nil
		}
		// Inline keys: `route 0.0.0.0/0 next-hop 1.2.3.4;`
		keys := rInst.node.Keys
		for i := 2; i+1 < len(keys); i += 2 {
			switch keys[i] {
			case "next-hop":
				r.NextHop = keys[i+1]
			case "preferred-metric":
				if err := setMetric(keys[i+1]); err != nil {
					return err
				}
			}
		}
		// Child-node shape (hierarchical blocks + flat-set replay).
		for _, p := range expandResolvingRuns9792(rInst.node.Children, preferredRouteSchema9792(ri != "")) { // #9792: expand a lenient-path packed run (#9235).
			switch p.Name() {
			case "next-hop":
				if v := nodeVal(p); v != "" {
					r.NextHop = v
				}
			case "preferred-metric":
				if v := nodeVal(p); v != "" {
					if err := setMetric(v); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// validateIPMonitoringStrict enforces the #1827 commit checks:
// the matched probe exists, every policy has at least one
// preferred-route, destinations/next-hops are family-consistent, and
// referenced routing instances exist. PR-1b additionally rejected
// `instance-type forwarding` targets; PR-2 lifted that rejection —
// forwarding instances now render into their dedicated kernel table
// (FRR `table <id>`), matching the dataplane's `<ri>.inet.0`, so the
// FRR-vs-dataplane divergence that motivated the fence is fixed.
//
// #1844: a next-hop value that is not an IP literal may instead name a
// DHCP-enabled interface unit (`next-hop ge-0/0/3.0`) — the injected
// route then tracks that unit's DHCP-learned gateway. This function
// also DERIVES the typed-model split for that form (it runs on every
// compile path, strict and lenient alike, so the derivation is present
// after boot Load as well as commit): on success
// PreferredRoute.NextHopInterface is set to the shared DHCPLeaseIfName
// lease key and NextHop is cleared (mutually exclusive). Idempotent:
// an already-derived route is left untouched.
func validateIPMonitoringStrict(cfg *Config) error {
	ipm := cfg.Services.IPMonitoring
	if ipm == nil {
		return nil
	}
	instances := make(map[string]*RoutingInstanceConfig)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			instances[ri.Name] = ri
		}
	}
	policyNames := make([]string, 0, len(ipm.Policies))
	for name := range ipm.Policies {
		policyNames = append(policyNames, name)
	}
	sort.Strings(policyNames)
	for _, name := range policyNames {
		pol := ipm.Policies[name]
		if pol == nil {
			continue
		}
		if pol.MatchRPMProbe == "" {
			return fmt.Errorf("services ip-monitoring policy %q: match rpm-probe is required", name)
		}
		if cfg.Services.RPM == nil || cfg.Services.RPM.Probes[pol.MatchRPMProbe] == nil {
			return fmt.Errorf("services ip-monitoring policy %q: match rpm-probe %q does not reference a configured services rpm probe",
				name, pol.MatchRPMProbe)
		}
		if len(pol.PreferredRoutes) == 0 {
			return fmt.Errorf("services ip-monitoring policy %q: at least one then preferred-route route is required", name)
		}
		for _, pr := range pol.PreferredRoutes {
			_, dst, err := net.ParseCIDR(pr.Destination)
			if err != nil {
				return fmt.Errorf("services ip-monitoring policy %q route %q: invalid destination prefix",
					name, pr.Destination)
			}
			switch {
			case pr.NextHopInterface != "":
				// Already derived (idempotent re-validation).
			case net.ParseIP(pr.NextHop) != nil:
				nh := net.ParseIP(pr.NextHop)
				if (dst.IP.To4() == nil) != (nh.To4() == nil) {
					return fmt.Errorf("services ip-monitoring policy %q route %s: next-hop %q address family does not match destination",
						name, pr.Destination, pr.NextHop)
				}
			default:
				leaseIface, err := resolveIPMonitoringInterfaceNextHop(cfg, name, pr, dst)
				if err != nil {
					return err
				}
				pr.NextHopInterface = leaseIface
				pr.NextHop = ""
			}
			if pr.RoutingInstance != "" {
				if _, ok := instances[pr.RoutingInstance]; !ok {
					return fmt.Errorf("services ip-monitoring policy %q route %s: routing-instance %q does not exist",
						name, pr.Destination, pr.RoutingInstance)
				}
			}
		}
	}
	return nil
}

// resolveIPMonitoringInterfaceNextHop classifies a non-IP-literal
// preferred-route next-hop value as a DHCP interface unit reference
// (#1844 plan §4.1) and returns the Linux lease key the runtime
// resolver will look up. The accepted form is `<ifd>.<unit-number>`
// where <ifd> is EXACTLY an interface name as configured under
// `interfaces` (Junos form, e.g. ge-0/0/3 — the dashed Linux form is
// not accepted) and <unit-number> is a configured unit of it with
// `family inet dhcp`. Restrictions (each with a distinct error):
//
//   - a bare ifd without `.unit` is rejected;
//   - management interfaces (fxp*/em*/fab* — the name classes the
//     daemon binds to the mgmt VRF) are rejected: collectDHCPRoutes
//     deliberately excludes mgmt leases from FRR, and an overlay route
//     through the mgmt gateway would leak management routing into the
//     default table;
//   - inet6 destinations are rejected (v4-only: DHCPv6 gateways are
//     RA-discovered link-locals and the snapshot RouteSnapshot has no
//     device field — v6 support is a wire-protocol follow-up);
//   - a unit without `family inet dhcp` is rejected (the route tracks
//     a DHCP-learned gateway by definition);
//   - tunnel and loopback interfaces are rejected explicitly (Codex
//     PR #1851 review): the interface compiler sets unit.DHCP from
//     the AST without an interface-class guard, so `family inet dhcp`
//     on a gr-/ip-/st0/lo0/fti unit DOES compile — a DHCP client on a
//     tunnel/loopback can never acquire a lease, so accepting it here
//     would only manufacture a permanently-unresolvable route.
func resolveIPMonitoringInterfaceNextHop(cfg *Config, polName string, pr *PreferredRoute, dst *net.IPNet) (string, error) {
	val := pr.NextHop
	if cfg.Interfaces.Interfaces[val] != nil {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: interface-typed next-hop requires <ifd>.<unit> (got bare interface %q)",
			polName, pr.Destination, val)
	}
	idx := strings.LastIndex(val, ".")
	if idx <= 0 || idx == len(val)-1 {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: next-hop %q is not a valid IP address or DHCP interface unit",
			polName, pr.Destination, val)
	}
	ifdName, unitStr := val[:idx], val[idx+1:]
	unitNum, err := strconv.Atoi(unitStr)
	ifc := cfg.Interfaces.Interfaces[ifdName]
	if err != nil || unitNum < 0 || ifc == nil {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: next-hop %q is not a valid IP address or DHCP interface unit (interface units use the configured Junos name, e.g. ge-0/0/3.0)",
			polName, pr.Destination, val)
	}
	// #7515: IsManagementIfName is the SSOT this must agree with. This refusal is
	// only truthful while it matches the class the daemon actually binds to
	// vrf-mgmt — that binding is WHY the lease is excluded from FRR, which is
	// what makes it unusable as a preferred-route next-hop.
	if IsManagementIfName(ifdName) {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: next-hop %q names a management interface; management leases cannot back an ip-monitoring preferred route",
			polName, pr.Destination, val)
	}
	if dst.IP.To4() == nil {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: interface-typed next-hop %q is inet-only (DHCPv6 gateways are RA-derived link-locals; inet6 support is a follow-up)",
			polName, pr.Destination, val)
	}
	unit := ifc.Units[unitNum]
	if unit == nil {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: next-hop %q: interface %s has no unit %d",
			polName, pr.Destination, val, ifdName, unitNum)
	}
	// #6731: the name test is IsTunnelOrLoopbackIfName, not raw prefixes.
	// `strings.HasPrefix(ifdName, "lo")` also matched `login0`, `"st"` matched
	// `start0`, `"fti"` matched `ftime0` and `"gr-"` matched `gr-eenwich` — all
	// ordinary data interfaces an operator may name and run a DHCP client on,
	// refused here with a message telling them they had named a tunnel.
	if ifc.Tunnel != nil || unit.Tunnel != nil || IsTunnelOrLoopbackIfName(ifdName) {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: next-hop %q names a tunnel or loopback interface; a DHCP-tracked next-hop requires a broadcast interface unit",
			polName, pr.Destination, val)
	}
	if !unit.DHCP {
		return "", fmt.Errorf("services ip-monitoring policy %q route %s: interface-typed next-hop requires family inet dhcp on %s unit %d",
			polName, pr.Destination, ifdName, unitNum)
	}
	return DHCPLeaseIfName(ifdName, unit), nil
}

func compileRPM(node *Node, svc *ServicesConfig) error {
	rpmCfg := svc.RPM
	if rpmCfg == nil {
		rpmCfg = &RPMConfig{Probes: make(map[string]*RPMProbe)}
	}
	if rpmCfg.Probes == nil {
		rpmCfg.Probes = make(map[string]*RPMProbe)
	}
	defaultProbeLimit := 0

	if probeLimitNode := node.FindChild("probe-limit"); probeLimitNode != nil {
		if v := nodeVal(probeLimitNode); v != "" {
			n, err := parseRPMRootPositiveInt("probe-limit", v)
			if err != nil {
				return err
			}
			defaultProbeLimit = n
		}
	}

	for _, probeInst := range namedInstances(node.FindChildren("probe")) {
		// #4820: find-or-create by name rather than always allocating a
		// fresh RPMProbe. A hand-authored `load override` config can carry
		// two literal `probe <name> { ... }` top-level sibling blocks under
		// `services rpm` — the hierarchical parser keeps them as separate
		// same-key siblings (it does not merge, same root cause as #4818's
		// security-zone finding), so namedInstances yields TWO entries for
		// the same probe name. The pre-fix unconditional `probe := &RPMProbe{...}`
		// + `rpmCfg.Probes[probe.Name] = probe` let the second instance
		// silently REPLACE the first, discarding ALL of its tests. Reusing
		// the existing probe (and its Tests map) lets both instances'
		// `test` blocks accumulate into one probe, keyed by test name —
		// matching Junos's merge of repeated same-name blocks.
		probe := rpmCfg.Probes[probeInst.name]
		if probe == nil {
			probe = &RPMProbe{
				Name:  probeInst.name,
				Tests: make(map[string]*RPMTest),
			}
			rpmCfg.Probes[probeInst.name] = probe
		}

		for _, testInst := range namedInstances(probeInst.node.FindChildren("test")) {
			// #8436: find-or-create the TEST too, one level below the probe.
			// The probe above was already fixed; this was not, and it is the
			// same defect one layer down — a second `test T { ... }` block
			// constructed a fresh RPMTest and overwrote the first under one
			// map key, so everything the first block set was silently
			// discarded while the flat-set spelling merged.
			//
			// It survived seven batches of #8436 because the CENSUS could not
			// see it: its synthesized probe omits the required `target`, so
			// the compile failed and the site was counted as
			// "a spelling did not parse or compile" rather than checked. That
			// skip is now itself pinned (dupConservationSkipped8436), so the
			// next container the census cannot probe is a recorded decision
			// instead of a silent count.
			//
			// THE DIFFERENT-NAMES CASE IS PRESERVED BY CONSTRUCTION: the
			// lookup is keyed on the test NAME, so two blocks naming different
			// tests occupy different keys and both survive.
			test := probe.Tests[testInst.name]
			if test == nil {
				test = &RPMTest{Name: testInst.name}
			}

			// #8939: split a packed run. `test T target address 10.0.0.1 …`
			// packs onto one node's Keys, so this switch read the first
			// property and dropped the rest — including the probe TARGET, and
			// a probe with no target is a probe that cannot detect the outage
			// it was configured for.
			for _, prop := range hoistAndSplitRun8939(testInst.node.Children, rpmProbeTestSchema8939()) {
				switch prop.Name() {
				case "probe-type":
					test.ProbeType = nodeVal(prop)
				case "target":
					// Handle "target 1.1.1.1;", the canonical Junos form
					// "target address 1.1.1.1;" (#1827), and
					// "target url http://1.1.1.1;" — in both inline-keys
					// and child-node AST shapes.
					if len(prop.Keys) >= 3 && (prop.Keys[1] == "url" || prop.Keys[1] == "address") {
						test.Target = prop.Keys[2]
					} else if urlChild := prop.FindChild("url"); urlChild != nil {
						test.Target = nodeVal(urlChild)
					} else if addrChild := prop.FindChild("address"); addrChild != nil {
						test.Target = nodeVal(addrChild)
					} else {
						test.Target = nodeVal(prop)
					}
				case "source-address":
					test.SourceAddress = nodeVal(prop)
				case "routing-instance":
					test.RoutingInstance = nodeVal(prop)
				case "destination-interface":
					test.DestinationInterface = nodeVal(prop)
				case "next-hop":
					test.NextHop = nodeVal(prop)
				case "probe-interval":
					if v := nodeVal(prop); v != "" {
						n, err := parseRPMPositiveInt(probe.Name, test.Name, "probe-interval", v)
						if err != nil {
							return err
						}
						test.ProbeInterval = n
					}
				case "probe-count":
					if v := nodeVal(prop); v != "" {
						n, err := parseRPMPositiveInt(probe.Name, test.Name, "probe-count", v)
						if err != nil {
							return err
						}
						test.ProbeCount = n
					}
				case "test-interval":
					if v := nodeVal(prop); v != "" {
						n, err := parseRPMPositiveInt(probe.Name, test.Name, "test-interval", v)
						if err != nil {
							return err
						}
						test.TestInterval = n
					}
				case "thresholds":
					// #14615: read through packedBody so the one-line
					// spelling `thresholds successive-loss N;`
					// (Keys=[thresholds,successive-loss,N], no
					// Children) compiles exactly as the braced
					// `thresholds { successive-loss N; }` does.
					// Iterating only prop.Children dropped the
					// inline value (ThresholdSuccessive stayed 0
					// -> default 3) and let `successive-loss 0`
					// bypass parseRPMPositiveInt. packedBody
					// returns prop unchanged when there is no
					// packed tail, so the block spelling is
					// unaffected; a nil schema likewise returns
					// the raw children.
					for _, th := range packedBody(prop, rpmThresholdsSchema14615()).Children {
						if th.Name() == "successive-loss" {
							if v := nodeVal(th); v != "" {
								n, err := parseRPMPositiveInt(probe.Name, test.Name, "thresholds successive-loss", v)
								if err != nil {
									return err
								}
								test.ThresholdSuccessive = n
							}
						}
					}
				case "probe-limit":
					if v := nodeVal(prop); v != "" {
						n, err := parseRPMPositiveInt(probe.Name, test.Name, "probe-limit", v)
						if err != nil {
							return err
						}
						test.ProbeLimit = n
					}
				case "destination-port":
					if v := nodeVal(prop); v != "" {
						n, err := parseRPMPositiveInt(probe.Name, test.Name, "destination-port", v)
						if err != nil {
							return err
						}
						test.DestPort = n
					}
				}
			}

			if test.ProbeLimit == 0 && defaultProbeLimit > 0 {
				test.ProbeLimit = defaultProbeLimit
			}

			if err := validateRPMTest(probe.Name, test); err != nil {
				return err
			}

			probe.Tests[test.Name] = test
		}
	}

	svc.RPM = rpmCfg
	return nil
}

func compileFlowMonitoring(node *Node, svc *ServicesConfig) error {
	fm := svc.FlowMonitoring
	if fm == nil {
		fm = &FlowMonitoringConfig{}
	}

	for _, v9Node := range node.FindChildren("version9") {
		if fm.Version9 == nil {
			fm.Version9 = &NetFlowV9Config{
				Templates: make(map[string]*NetFlowV9Template),
			}
		} else if fm.Version9.Templates == nil {
			fm.Version9.Templates = make(map[string]*NetFlowV9Template)
		}
		v9cfg := fm.Version9
		for _, tmplInst := range namedInstances(v9Node.FindChildren("template")) {
			// #8436: FIND-OR-CREATE, not construct-and-overwrite. Two hierarchical
			// blocks with one name are ONE object in Junos, and the flat-set
			// spelling already merges them; constructing a fresh value per block
			// made the LAST block win and silently discarded the first's
			// configuration. Silently, because there is no commit gate on this
			// container — reachable through a hierarchical file, `load merge` or
			// `load override`, not through `set`.
			//
			// Merging is safe field-by-field for the same reason as the other
			// sites in this family: every scalar is assigned inside a
			// `switch prop.Name()` arm, so a block that does not mention a leaf
			// never reaches its assignment and cannot reset it, and the slice
			// fields append rather than replace.
			tmpl, found := v9cfg.Templates[tmplInst.name]
			if !found || tmpl == nil {
				tmpl = &NetFlowV9Template{Name: tmplInst.name}
			}
			// #9235: `template t1 flow-active-timeout 60 flow-inactive-timeout 15`
			// is ONE command nested into a chain, so this loop read the active
			// timeout and left the inactive one at 0 -- the exporter never aged an
			// idle flow out and the collector saw flows that had already ended.
			// Lenient path only.
			for _, prop := range expandRunChildren9235(tmplInst.node.Children, version9TemplateSchema9235()) {
				switch prop.Name() {
				case "flow-active-timeout":
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							tmpl.FlowActiveTimeout = n
						}
					}
				case "flow-inactive-timeout":
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							tmpl.FlowInactiveTimeout = n
						}
					}
				case "template-refresh-rate":
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							tmpl.TemplateRefreshRate = n
						}
					}
					if secNode := prop.FindChild("seconds"); secNode != nil {
						if v := nodeVal(secNode); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								tmpl.TemplateRefreshRate = n
							}
						}
					}
				case "ipv4-template", "ipv6-template":
					tmpl.ExportExtensions = append(tmpl.ExportExtensions, parseExportExtensions(prop)...)
				}
			}
			v9cfg.Templates[tmpl.Name] = tmpl
		}
	}

	for _, ipfixNode := range node.FindChildren("version-ipfix") {
		if fm.VersionIPFIX == nil {
			fm.VersionIPFIX = &NetFlowIPFIXConfig{
				Templates: make(map[string]*NetFlowIPFIXTemplate),
			}
		} else if fm.VersionIPFIX.Templates == nil {
			fm.VersionIPFIX.Templates = make(map[string]*NetFlowIPFIXTemplate)
		}
		ipfixCfg := fm.VersionIPFIX
		for _, tmplInst := range namedInstances(ipfixNode.FindChildren("template")) {
			// #8436: FIND-OR-CREATE, not construct-and-overwrite. Two hierarchical
			// blocks with one name are ONE object in Junos, and the flat-set
			// spelling already merges them; constructing a fresh value per block
			// made the LAST block win and silently discarded the first's
			// configuration. Silently, because there is no commit gate on this
			// container — reachable through a hierarchical file, `load merge` or
			// `load override`, not through `set`.
			//
			// Merging is safe field-by-field for the same reason as the other
			// sites in this family: every scalar is assigned inside a
			// `switch prop.Name()` arm, so a block that does not mention a leaf
			// never reaches its assignment and cannot reset it, and the slice
			// fields append rather than replace.
			tmpl, found := ipfixCfg.Templates[tmplInst.name]
			if !found || tmpl == nil {
				tmpl = &NetFlowIPFIXTemplate{Name: tmplInst.name}
			}
			// #9235: same chain loss as the version9 template above.
			for _, prop := range expandRunChildren9235(tmplInst.node.Children, ipfixTemplateSchema9235()) {
				switch prop.Name() {
				case "flow-active-timeout":
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							tmpl.FlowActiveTimeout = n
						}
					}
				case "flow-inactive-timeout":
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							tmpl.FlowInactiveTimeout = n
						}
					}
				case "template-refresh-rate":
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							tmpl.TemplateRefreshRate = n
						}
					}
					if secNode := prop.FindChild("seconds"); secNode != nil {
						if v := nodeVal(secNode); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								tmpl.TemplateRefreshRate = n
							}
						}
					}
				case "ipv4-template", "ipv6-template":
					tmpl.ExportExtensions = append(tmpl.ExportExtensions, parseExportExtensions(prop)...)
				}
			}
			ipfixCfg.Templates[tmpl.Name] = tmpl
		}
	}

	svc.FlowMonitoring = fm
	return nil

}

// compileForwardingOptions compiles one forwarding-options stanza on the
// strict policy (strictCompileOpts, #17148). It is a test seam for the
// #8797 family-mode cells; production dispatch goes through
// compileForwardingOptionsWithOpts with the caller's opts.
func compileForwardingOptions(node *Node, fo *ForwardingOptionsConfig) error {
	if err := compileForwardingOptionsWithOpts(node, fo, strictCompileOpts(), nil); err != nil {
		return err
	}
	return finalizeForwardingOptions19484(fo, strictCompileOpts(), nil)
}

// forwardingFamilyKnown17196 / samplingFamilyKnown17196 are the declared
// family token sets for the #17196 unknown-family diagnostic at the two
// forwarding-options tops. `forwarding-options family` declares the
// canonical Junos AF token set — the same thirteen tokens as
// interfaceFamilyKnown17196 (compiler_interfaces.go): only inet6 is
// consumed here (the #8797 `mode` leaf); the rest are known-but-unconsumed,
// accepted inert with a #18881 advisory instead of rejected, because bare
// `forwarding-options family mpls|ccc|…` is valid Junos that #12090 kept
// accepted and #17196's `{inet6}`-only set made a strict-commit error
// (#18881). A sampling instance's `family` declares inet/inet6. A token
// outside the caller's set — or an undeclared residue token on a
// structured member — is unknown.
var forwardingFamilyKnown17196 = map[string]bool{
	"inet": true, "inet6": true, "inet-vpn": true, "inet6-vpn": true,
	"iso": true, "mpls": true, "ccc": true, "tcc": true, "bridge": true,
	"vpls": true, "ethernet-switching": true, "evpn": true, "any": true,
}

var forwardingFamilyKnownSorted17196 = sortedFamilyKeys17196(forwardingFamilyKnown17196)

var samplingFamilyKnown17196 = map[string]bool{"inet": true, "inet6": true}

var samplingFamilyKnownSorted17196 = sortedFamilyKeys17196(samplingFamilyKnown17196)

func compileForwardingOptionsWithOpts(node *Node, fo *ForwardingOptionsConfig, opts compileOpts, warnings *[]string) error {
	for _, sampNode := range node.FindChildren("sampling") {
		if err := compileSampling(sampNode, fo, opts, warnings); err != nil {
			return err
		}
	}

	// #9411/#19484: compile every sibling `dhcp-relay` node that is NOT the
	// `dhcp-relay dhcpv6 { … }` spelling, merging into fo.DHCPRelay across
	// sibling blocks and repeated forwarding-options roots without wiping
	// fo.DHCPRelay.V6. Post-merge relay-level active-server-group inheritance
	// (#16580) and v4/v6 semantic validation (#11693, #9553) run once in
	// finalizeForwardingOptions19484 after all forwarding-options roots finish.
	for _, relayNode := range dhcpRelayV4Nodes9411(node) {
		if err := compileDHCPRelay(relayNode, fo); err != nil {
			return err
		}
	}

	// #9553/#19484: compile every DHCPv6 family subtree separately into
	// fo.DHCPRelay.V6, merging across sibling blocks and repeated roots.
	compileDHCPRelayV6(node, fo)

	// Parse `family inet6 { mode <flow-based|packet-based> }` (#8797).
	//
	// `family` is declared compoundKey, so the parser and SetPath BOTH produce
	// ONE node with Keys=["family","inet6"] -- the address family is part of
	// the node's key, not a child of it. The previous lookup was
	// FindChild("family").FindChild("inet6"), a two-level descent that only
	// matches the SPLIT shape `family { inet6 { … } }`, which nothing an
	// operator can type produces:
	//
	//	family inet6 { mode packet-based; }   compound   -> was ""
	//	family { inet6 { mode … } }           split      -> was "packet-based"
	//	set forwarding-options family inet6 mode …       -> was ""
	//
	// So the leaf completed, validated, committed clean and rendered back,
	// while the compiled value stayed empty for every spelling that can
	// actually reach it. The one shape that worked is the one the #2419 census
	// synthesizes, which is why it read as "declared but unread" rather than as
	// a shape mismatch.
	//
	// This is the same defect as #8763's traversal bug -- a two-level lookup
	// against a one-node compound key -- in a compiler instead of the
	// normalizer. The both-shapes walk is the shared familyMembers
	// extractor (#17196, family_members.go); Name() rather than Keys[0]
	// for the same reason recorded there (#7522: a persisted AST need not
	// have non-empty Keys, and a bad persisted state must error rather
	// than panic).
	//
	// #17196: an unknown member (empty Af, undeclared token, or
	// undeclared residue — e.g. `family { bogus inet6 { mode … } }`,
	// which the old Keys[1] preference silently discarded to install
	// inet6) is reported through the #9017-style diagnostic: strict
	// rejects, lenient warns and installs nothing for that member. The
	// declared set is the canonical Junos AF token set; a genuinely
	// unknown token still rejects.
	//
	// #18881: the other declared families are known-but-unconsumed. They
	// commit INERT with an advisory (the settled accepted-only shape, cf.
	// the #8797 mode advisory in compiler_validate_warn.go) — bare
	// `forwarding-options family mpls|ccc|…` is valid Junos that #12090
	// kept accepted, and #17196's {inet6}-only set turned it into a
	// strict-commit error. Their filter/simple-filter content stays
	// owned by the #12090 gate.
	for _, famNode := range node.FindChildren("family") {
		for _, m := range familyMembers(famNode) {
			afNode, afName := m.AfNode, m.Af
			// #18881 fold: at THIS top only, a structured member carrying
			// ANY residue (a second token after the family name, e.g.
			// `family { inet6 mpls { mode … } }`) is unknown regardless of
			// set membership — a `forwarding-options family` member names
			// ONE address family, and the canonical-set widening otherwise
			// let the malformed member commit and install as inet6. The
			// interfaces/sampling callsites keep the set-membership rule.
			// An unknown effective token keeps the #17196 diagnostic (it
			// names the effective token); the residue message below is for
			// members whose every token IS declared yet malformed.
			unknown18881 := unknownFamilyMember17196(m, forwardingFamilyKnown17196)
			residue18881 := !unknown18881 && len(m.Residue) > 0
			if unknown18881 || residue18881 {
				msg := unknownFamilyMsg17196("forwarding-options family",
					m, forwardingFamilyKnown17196, forwardingFamilyKnownSorted17196,
					opts.lenientFamilyMembers17196)
				if residue18881 {
					msg = fmt.Sprintf("forwarding-options family %q carries a trailing %q token "+
						"— a member names one address family (known: %s): the configuration "+
						"under it compiles to NOTHING: it commits clean, renders in "+
						"`show configuration`, and takes no effect at all (#18881)",
						m.Af, m.Residue[0], strings.Join(forwardingFamilyKnownSorted17196, ", "))
				}
				if opts.lenientFamilyMembers17196 {
					if warnings != nil {
						*warnings = append(*warnings, msg+"; skipping that family member")
					}
					continue
				}
				return fmt.Errorf("%s", msg)
			}
			if afName != "inet6" {
				if warnings != nil {
					*warnings = append(*warnings, fmt.Sprintf(
						"forwarding-options family %s is accepted-only — xpf has no consumer "+
							"for forwarding-options under this family, so the configuration under it "+
							"has no runtime effect (#18881)", afName))
				}
				continue
			}
			for _, modeNode := range afNode.FindChildren("mode") {
				if v := nodeVal(modeNode); v != "" {
					fo.FamilyInet6Mode = v
				}
			}
		}
	}

	for _, pmNode := range node.FindChildren("port-mirroring") {
		if err := compilePortMirroring(pmNode, fo, opts.lenientPortMirroring15256, warnings); err != nil {
			return err
		}
	}

	// #2008 H13 Stage 1: presence flag (mirrors security power-mode-disable).
	if node.FindChild("allow-dataplane-sleep") != nil {
		fo.AllowDataplaneSleep = true
	}

	if err := compileForwardingGroupsAndPolicies(node, fo); err != nil {
		return err
	}

	return nil
}

func compilePortMirroring(node *Node, fo *ForwardingOptionsConfig, lenient bool, warnings *[]string) error {
	// #15650: reuse/merge fo.PortMirroring across repeated port-mirroring
	// blocks and repeated forwarding-options roots (compileSections calls
	// compileForwardingOptionsWithOpts once per root). Fresh allocation here
	// dropped every earlier block.
	pm := fo.PortMirroring
	if pm == nil {
		pm = &PortMirroringConfig{
			Instances: make(map[string]*PortMirrorInstance),
		}
	}
	if pm.Instances == nil {
		pm.Instances = make(map[string]*PortMirrorInstance)
	}
	// #15256 A85-04: shape gate. Before this, any child other than
	// instance/input{rate,ingress/interface}/output/interface was silently
	// ignored: unknown statements compiled to no mirror, `family`/`egress`
	// to a mirror without that scope, the instance-less global form to an
	// empty table, and an instance with no ingress to a never-firing entry
	// — all with a green commit. Strict rejects; lenient warns and keeps
	// the modelled subset (#1960 no-brick).
	var shapeErrs []string
	shapeErr := func(format string, args ...any) {
		shapeErrs = append(shapeErrs, fmt.Sprintf(format, args...))
	}
	for _, child := range node.Children {
		if child.Name() != "instance" {
			shapeErr("forwarding-options port-mirroring: statement %q is not modelled (only `instance <name>` is supported); it would compile to no mirror — remove it", child.Name())
		}
	}
	if len(node.Keys) > 1 {
		shapeErr("forwarding-options port-mirroring: statement %q is not modelled (only `instance <name>` is supported); it would compile to no mirror — remove it", node.Keys[1])
	}
	// #3972: an invalid port-mirroring entry is a HARD commit reject naming
	// the offending instance, NOT a green commit that later fail-closes the
	// WHOLE mirror table with only a warn in the snapshot builder. This
	// realizes the #1376 design ("Duplicate ingress ifindex config must be
	// rejected at commit time", docs/pr/1373-retire-ebpf-dataplane/
	// plan-1376-port-mirroring.md) which the original implementation deferred
	// to buildMirrorConfigSnapshots — where one bad entry dropped every valid
	// mirror session silently. Reject up front so an operator with 3 good
	// sessions + 1 typo'd 4th sees the specific error and fixes it instead of
	// losing all mirroring.
	//
	// The mirror table contract is one output per ingress interface, so an
	// ingress source may be used only ONCE across all instances. Ingress
	// names are normalized with LinuxIfName so the vSRX ("ge-0/0/0.0") and
	// Linux ("ge-0-0-0.0") spellings of one interface are recognized as the
	// same source (matching the snapshot builder's ifindex dedup).
	ingressOwner := make(map[string]string)
	// Seed owners from already-merged instances so a duplicate ingress in a
	// later repeated block is still rejected, not silently appended.
	for name, existing := range pm.Instances {
		if existing == nil {
			continue
		}
		for _, v := range existing.Input {
			ingressOwner[LinuxIfName(v)] = name
		}
	}

	for _, inst := range namedInstances(node.FindChildren("instance")) {
		mi := pm.Instances[inst.name]
		if mi == nil {
			mi = &PortMirrorInstance{Name: inst.name}
			pm.Instances[inst.name] = mi
		}
		for _, child := range inst.node.Children {
			switch child.Name() {
			case "input", "output":
			case "family":
				shapeErr("port-mirroring instance %q: `family` is not modelled; the mirror would apply without the family scope — remove it", inst.name)
			default:
				shapeErr("port-mirroring instance %q: unknown statement %q is not modelled; it would be silently dropped — remove it", inst.name, child.Name())
			}
		}
		for _, inputNode := range inst.node.FindChildren("input") {
			for _, child := range inputNode.Children {
				switch child.Name() {
				case "rate", "ingress":
				case "egress":
					shapeErr("port-mirroring instance %q: `input egress` is not modelled (only ingress mirroring is supported); it would be silently dropped — remove it", inst.name)
				default:
					shapeErr("port-mirroring instance %q: unknown input statement %q is not modelled; it would be silently dropped — remove it", inst.name, child.Name())
				}
			}
			for _, ingressNode := range inputNode.FindChildren("ingress") {
				for _, child := range ingressNode.Children {
					if child.Name() != "interface" {
						shapeErr("port-mirroring instance %q: unknown ingress statement %q is not modelled; it would be silently dropped — remove it", inst.name, child.Name())
					}
				}
			}
		}
		for _, outputNode := range inst.node.FindChildren("output") {
			for _, child := range outputNode.Children {
				if child.Name() != "interface" {
					shapeErr("port-mirroring instance %q: unknown output statement %q is not modelled; it would be silently dropped — remove it", inst.name, child.Name())
				}
			}
		}
		for _, inputNode := range inst.node.FindChildren("input") {
			for _, rateNode := range inputNode.FindChildren("rate") {
				v, empty, ok := portMirroringScalarLeafValue(rateNode)
				if empty {
					shapeErr("port-mirroring instance %q: `input rate` requires an integer value (0..%d; 0 mirrors every packet) (#19485)", inst.name, math.MaxUint32)
					continue
				}
				if !ok {
					shapeErr("port-mirroring instance %q: `input rate` expects a single integer value without extra tokens or nested blocks (0..%d; 0 mirrors every packet) (#19485)", inst.name, math.MaxUint32)
					continue
				}
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					return fmt.Errorf("port-mirroring instance %q: invalid input rate %q: must be a non-negative integer (0..%d; 0 mirrors every packet)", inst.name, v, math.MaxUint32)
				}
				if n < 0 {
					// uint32(InputRate) in the snapshot builder would wrap a
					// negative rate into a huge 1-in-N sampling divisor.
					return fmt.Errorf("port-mirroring instance %q: input rate must not be negative, got %d", inst.name, n)
				}
				mi.InputRate = int(n)
				if n > math.MaxUint32 {
					// #19485 (#8597): uint32(InputRate) wraps above math.MaxUint32
					// (4294967296 wraps to 0 = mirror every packet). Strict rejects;
					// lenient warns and preserves InputRate so
					// PortMirroringInstanceExcludedReason drops it fail-closed and
					// show surfaces annotate it.
					shapeErr("port-mirroring instance %q: input rate %d exceeds 32-bit wire maximum %d (0..%d; 0 mirrors every packet) (#19485)", inst.name, n, math.MaxUint32, math.MaxUint32)
				}
			}
			for _, ingressNode := range inputNode.FindChildren("ingress") {
				addIngress := func(v string) error {
					key := LinuxIfName(v)
					if owner, dup := ingressOwner[key]; dup {
						if owner == inst.name {
							return fmt.Errorf("port-mirroring instance %q: duplicate ingress interface %q", inst.name, v)
						}
						return fmt.Errorf("port-mirroring: ingress interface %q is mirrored by both instance %q and %q (one output per ingress interface)", v, owner, inst.name)
					}
					ingressOwner[key] = inst.name
					mi.Input = append(mi.Input, v)
					return nil
				}
				// Flat-set spelling packs interfaces onto the ingress Keys.
				for _, v := range ingressNode.Keys[1:] {
					if v == "" || v == "interface" {
						continue
					}
					if err := addIngress(v); err != nil {
						return err
					}
				}
				for _, child := range ingressNode.Children {
					if child.Name() == "interface" {
						// #19199: validate and read ALL values across
						// child.Keys[1:] and leaf child.Children; reject empty
						// `interface;` / `interface { }`, empty quoted tokens,
						// nested sub-blocks (including empty `{ }`), and
						// multi-token block children via shapeErr (strict
						// reject, lenient warn).
						if len(child.Keys) <= 1 && len(child.Children) == 0 {
							shapeErr("port-mirroring instance %q: `input ingress interface` requires at least one interface name — add an interface or remove the empty statement (#19199)", inst.name)
							continue
						}
						for _, v := range child.Keys[1:] {
							if v == "" {
								shapeErr("port-mirroring instance %q: `input ingress interface` contains an empty interface name — remove it (#19199)", inst.name)
								continue
							}
							if err := addIngress(v); err != nil {
								return err
							}
						}
						for _, vn := range child.Children {
							if vn == nil || len(vn.Children) > 0 || !vn.IsLeaf || len(vn.Keys) != 1 || vn.Keys[0] == "" {
								tok := ""
								if vn != nil && len(vn.Keys) > 0 {
									tok = strings.Join(vn.Keys, " ")
								}
								shapeErr("port-mirroring instance %q: malformed `input ingress interface` block entry %q (expected one bare interface name per statement, no nested block) — fix or remove it (#19199)", inst.name, tok)
								continue
							}
							if err := addIngress(vn.Keys[0]); err != nil {
								return err
							}
						}
					}
				}
			}
		}

		for _, outputNode := range inst.node.FindChildren("output") {
			for _, ifNode := range outputNode.FindChildren("interface") {
				v, empty, ok := portMirroringScalarLeafValue(ifNode)
				if empty {
					shapeErr("port-mirroring instance %q: `output interface` requires an interface name — add an interface or remove the empty statement (#19485)", inst.name)
					continue
				}
				if !ok {
					shapeErr("port-mirroring instance %q: `output interface` expects a single interface name without extra tokens or nested blocks (#19485)", inst.name)
					continue
				}
				if mi.Output != "" && LinuxIfName(mi.Output) != LinuxIfName(v) {
					shapeErr("port-mirroring instance %q: conflicting output interfaces %q and %q (an instance supports only one output interface) (#19485)", inst.name, mi.Output, v)
				}
				mi.Output = v
			}
		}

		// Zero-ingress and missing-output are NOT reported here: a later
		// repeated block or forwarding-options root may still supply them
		// (#15650 split input/output). validatePortMirroringZeroIngress15650
		// and validatePortMirroringOutputRequired19485 run after
		// compileSections on the fully merged table.
	}
	if len(shapeErrs) > 0 {
		if !lenient {
			return fmt.Errorf("%s", shapeErrs[0])
		}
		if warnings != nil {
			*warnings = append(*warnings, shapeErrs...)
		}
	}
	fo.PortMirroring = pm
	return nil
}

// portMirroringScalarLeafValue extracts the single authored value from a
// scalar port-mirroring leaf (`input rate` or `output interface`), enforcing
// scalar arity (#19485):
//   - empty leaf / empty block (`leaf;` / `leaf "";` / `leaf { }` / `leaf { ""; }`): empty=true
//   - valid inline scalar (`leaf <v>;`, len(Keys)==2 && len(Children)==0): ok=true
//   - valid single-entry block (`leaf { <v>; }`, len(Keys)==1 && len(Children)==1,
//     single leaf child with 1 non-empty key and 0 children): ok=true
//   - any extra token, extra block child, mixed Keys+Children, or nested block: ok=false
func portMirroringScalarLeafValue(n *Node) (val string, empty bool, ok bool) {
	if n == nil {
		return "", true, false
	}
	if len(n.Keys) <= 1 && len(n.Children) == 0 {
		return "", true, false
	}
	if len(n.Keys) == 2 && len(n.Children) == 0 {
		if n.Keys[1] == "" {
			return "", true, false
		}
		return n.Keys[1], false, true
	}
	if len(n.Keys) == 1 && len(n.Children) == 1 {
		ch := n.Children[0]
		if ch != nil && ch.IsLeaf && len(ch.Children) == 0 && len(ch.Keys) == 1 {
			if ch.Keys[0] == "" {
				return "", true, false
			}
			return ch.Keys[0], false, true
		}
	}
	return "", false, false
}

// validatePortMirroringZeroIngress15650 is the #15256 zero-ingress shape
// gate, deferred to after all forwarding-options roots have merged
// (#15650). Strict rejects; lenient warns (#1960).
func validatePortMirroringZeroIngress15650(fo *ForwardingOptionsConfig, lenient bool, warnings *[]string) error {
	if fo == nil || fo.PortMirroring == nil {
		return nil
	}
	var names []string
	for name, inst := range fo.PortMirroring.Instances {
		if inst == nil || len(inst.Input) == 0 {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	var errs []string
	for _, name := range names {
		errs = append(errs, fmt.Sprintf("port-mirroring instance %q: no ingress interfaces configured (an instance with zero ingress interfaces mirrors nothing) — add `input ingress interface <if>` or remove the instance", name))
	}
	if !lenient {
		return fmt.Errorf("%s", errs[0])
	}
	if warnings != nil {
		*warnings = append(*warnings, errs...)
	}
	return nil
}

// validatePortMirroringOutputRequired19485 is the #19485 missing-output
// commit gate, deferred to after all forwarding-options roots have merged
// (#15650 split input/output). Strict rejects; lenient warns (#1960) and
// PortMirroringInstanceExcludedReason drops the instance fail-closed at
// runtime while show surfaces annotate it.
func validatePortMirroringOutputRequired19485(fo *ForwardingOptionsConfig, lenient bool, warnings *[]string) error {
	if fo == nil || fo.PortMirroring == nil {
		return nil
	}
	var names []string
	for name, inst := range fo.PortMirroring.Instances {
		if inst == nil || inst.Output == "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	var errs []string
	for _, name := range names {
		errs = append(errs, fmt.Sprintf("port-mirroring instance %q: no output interface configured (an instance without an output interface mirrors nothing) — add `output interface <if>` or remove the instance (#19485)", name))
	}
	if !lenient {
		return fmt.Errorf("%s", errs[0])
	}
	if warnings != nil {
		*warnings = append(*warnings, errs...)
	}
	return nil
}

func compileSampling(node *Node, fo *ForwardingOptionsConfig, opts compileOpts, warnings *[]string) error {
	if fo.Sampling == nil {
		fo.Sampling = &SamplingConfig{
			Instances: make(map[string]*SamplingInstance),
		}
	}
	sc := fo.Sampling
	if sc.Instances == nil {
		sc.Instances = make(map[string]*SamplingInstance)
	}

	for _, sampInst := range namedInstances(node.FindChildren("instance")) {
		// #19484: reuse/merge existing sampling instance across repeated
		// sampling blocks and repeated forwarding-options roots instead of
		// overwriting earlier InputRate or family outputs.
		inst := sc.Instances[sampInst.name]
		if inst == nil {
			inst = &SamplingInstance{Name: sampInst.name}
			sc.Instances[inst.Name] = inst
		}

		for _, inputNode := range sampInst.node.FindChildren("input") {
			if len(inputNode.Keys) >= 3 && inputNode.Keys[1] == "rate" {
				if n, err := strconv.Atoi(inputNode.Keys[2]); err == nil {
					inst.InputRate = n
				}
			}
			for _, prop := range inputNode.Children {
				if prop.Name() == "rate" {
					if v := nodeVal(prop); v != "" {
						if n, err := strconv.Atoi(v); err == nil {
							inst.InputRate = n
						}
					}
				}
			}
		}

		for _, familyNode := range sampInst.node.FindChildren("family") {
			for _, m := range familyMembers(familyNode) {
				afNode, afName := m.AfNode, m.Af
				// #17196: the shared extractor is nil-safe (Name()
				// returns "" for an empty-Keys child, #4827/#7522);
				// the old hand copy indexed Keys[0] with no guard and
				// panicked on a malformed persisted/synced AST. An
				// unknown member (empty Af, undeclared token, or
				// undeclared residue — e.g. `family { bogus inet { … } }`,
				// which the old Keys[1] preference silently discarded)
				// is reported through the #9017-style diagnostic:
				// strict rejects, lenient warns and installs nothing.
				if unknownFamilyMember17196(m, samplingFamilyKnown17196) {
					msg := unknownFamilyMsg17196(
						fmt.Sprintf("forwarding-options sampling instance %q family", sampInst.name),
						m, samplingFamilyKnown17196, samplingFamilyKnownSorted17196,
						opts.lenientFamilyMembers17196)
					if opts.lenientFamilyMembers17196 {
						if warnings != nil {
							*warnings = append(*warnings, msg+"; skipping that family member")
						}
						continue
					}
					return fmt.Errorf("%s", msg)
				}
				switch afName {
				case "inet":
					inst.FamilyInet = compileSamplingFamily(afNode, inst.FamilyInet)
				case "inet6":
					inst.FamilyInet6 = compileSamplingFamily(afNode, inst.FamilyInet6)
				}
			}
		}
	}

	fo.Sampling = sc
	return nil
}

func compileSamplingFamily(node *Node, sf *SamplingFamily) *SamplingFamily {
	if sf == nil {
		sf = &SamplingFamily{}
	}

	// Junos accepts `source-address` at TWO hierarchies under `output`:
	// directly under `output` (the per-output default that every
	// flow-server inherits) and nested inside an individual flow-server
	// (the per-collector override). The output-level default is stored on
	// SamplingFamily.SourceAddress (#2605); each flow-server-nested value
	// is tracked PER COLLECTOR on FlowServer.SourceAddress (#3745) so
	// multiple collectors of the same family each keep their own source.
	// The inline-jflow fallback to SamplingFamily.SourceAddress runs once
	// in finalizeForwardingOptions19484 after all blocks merge (#19484).
	for _, outputNode := range node.FindChildren("output") {
		// #8939: split a packed run. `output inline-jflow source-address 10.0.0.1`
		// is ONE child node, so this switch read `inline-jflow` and dropped the
		// export source-address with it — flow records then leave with whatever
		// source the stack picks, which is what a collector keys its device
		// identity on.
		for _, child := range hoistAndSplitRun8939(outputNode.Children, samplingOutputSchema8939()) {
			switch child.Name() {
			case "source-address":
				// Output-level default: the source-address sibling of
				// flow-server under `output { ... }`. Standard Junos
				// hierarchy — previously dropped silently (#2605).
				if v := nodeVal(child); v != "" {
					sf.SourceAddress = v
				}
			case "flow-server":
				for _, fsInst := range namedInstances([]*Node{child}) {
					if fsInst.name == "" {
						continue
					}
					fs := findOrCreateFlowServer19484(sf, fsInst.name)
					for _, prop := range expandResolvingRuns9792(fsInst.node.Children, samplingFlowServerSchema9792()) { // #9792: expand a lenient-path packed run (#9235).
						switch prop.Name() {
						case "port":
							if v := nodeVal(prop); v != "" {
								if n, err := strconv.Atoi(v); err == nil {
									fs.Port = n
								}
							}
						case "version9-template":
							if v := nodeVal(prop); v != "" {
								fs.Version9Template = v
							}
							fs.VersionIPFIXTemplate = ""
							fs.Version = FlowServerVersion9
						case "version9":
							// Hierarchical: version9 { template { <name>; } }
							fs.Version = FlowServerVersion9
							fs.VersionIPFIXTemplate = ""
							for _, tmplNode := range prop.FindChildren("template") {
								if v := nodeVal(tmplNode); v != "" {
									fs.Version9Template = v
								} else if len(tmplNode.Children) > 0 {
									fs.Version9Template = tmplNode.Children[0].Name()
								}
							}
						case "version-ipfix-template":
							if v := nodeVal(prop); v != "" {
								fs.VersionIPFIXTemplate = v
							}
							fs.Version9Template = ""
							fs.Version = FlowServerVersionIPFIX
						case "version-ipfix":
							// Hierarchical: version-ipfix { template { <name>; } }
							// Junos binds each flow-server to exactly one export
							// version; the per-server version-ipfix selector routes
							// THIS collector to the IPFIX exporter only (#2136).
							fs.Version = FlowServerVersionIPFIX
							fs.Version9Template = ""
							for _, tmplNode := range prop.FindChildren("template") {
								if v := nodeVal(tmplNode); v != "" {
									fs.VersionIPFIXTemplate = v
								} else if len(tmplNode.Children) > 0 {
									fs.VersionIPFIXTemplate = tmplNode.Children[0].Name()
								}
							}
						case "source-address":
							// Per-collector override (flow-server-nested).
							// Stored PER COLLECTOR (#3745) so multiple
							// flow-servers of the same family each keep their
							// own source; the manager resolves the effective
							// bind (this override else the family default).
							if v := nodeVal(prop); v != "" {
								fs.SourceAddress = v
							}
						}
					}
				}
			case "inline-jflow":
				sf.InlineJflow = true
				for _, saNode := range child.FindChildren("source-address") {
					if v := nodeVal(saNode); v != "" {
						sf.InlineJflowSourceAddress = v
					}
				}
				// Also handle inline keys: "inline-jflow source-address X"
				for i := 1; i < len(child.Keys)-1; i++ {
					if child.Keys[i] == "source-address" && child.Keys[i+1] != "" {
						sf.InlineJflowSourceAddress = child.Keys[i+1]
					}
				}
			}
		}
	}

	return sf
}

func compileDHCPRelay(node *Node, fo *ForwardingOptionsConfig) error {
	// #19484: reuse/merge fo.DHCPRelay across repeated dhcp-relay sibling
	// blocks and repeated forwarding-options roots so earlier v4 relay
	// definitions and fo.DHCPRelay.V6 are never overwritten.
	relay := fo.DHCPRelay
	if relay == nil {
		relay = &DHCPRelayConfig{
			ServerGroups: make(map[string]*DHCPRelayServerGroup),
			Groups:       make(map[string]*DHCPRelayGroup),
		}
	}
	if relay.ServerGroups == nil {
		relay.ServerGroups = make(map[string]*DHCPRelayServerGroup)
	}
	if relay.Groups == nil {
		relay.Groups = make(map[string]*DHCPRelayGroup)
	}

	// #16580: Junos relay-level `active-server-group` is the default
	// server group for v4 groups that do not override it (the v6
	// compiler implements the same inheritance, #9553). Read every
	// shape the statement can arrive in: a braced/flat-set child, a
	// singly-elided tail on the relay node's own Keys
	// (`dhcp-relay active-server-group sg …`), and a fully packed
	// tail on the forwarding-options node (handled by the caller-
	// visible packed form below). A braced child with children is
	// malformed (mirrors the v6 scalar gate) and contributes no
	// value; strict validation of the effective group below then
	// fails closed.
	// A packed run can also arrive as ONE child carrying the whole
	// tail (the #8768 splitter declines it: `server-group`'s value
	// tokens are not schema children). Expand such runs first so the
	// readers below see the braced shape.
	node = dhcpRelayExpandPacked16580(node)
	for _, prop := range node.FindChildren("active-server-group") {
		if prop != nil && len(prop.Children) == 0 && len(prop.Keys) == 2 {
			if v := nodeVal(prop); v != "" {
				relay.ActiveServerGroup = v
			}
		}
	}
	for i := 1; i < len(node.Keys); i++ {
		if node.Keys[i] == "active-server-group" && i+1 < len(node.Keys) && !dhcpRelayKnownStmt19200(node.Keys[i+1]) {
			if v := node.Keys[i+1]; v != "" {
				relay.ActiveServerGroup = v
			}
			i++
		}
	}

	for _, sgInst := range namedInstances(node.FindChildren("server-group")) {
		sg := relay.ServerGroups[sgInst.name]
		if sg == nil {
			sg = &DHCPRelayServerGroup{Name: sgInst.name}
			relay.ServerGroups[sg.Name] = sg
		}
		// Inline keys (#1797 dual-AST): "server-group sg1 10.1.1.1;" or
		// container-packed "server-group { sg1 10.1.1.1; }" packs the server
		// addresses in the instance tail.
		sg.Servers = appendUniqueNonEmpty19484(sg.Servers, instanceValueTail(sgInst.node, sgInst.name)...)
		// Block form: every child is a server address; a child line may
		// itself carry several addresses in its Keys (#1813).
		for _, child := range sgInst.node.Children {
			if child != nil {
				sg.Servers = appendUniqueNonEmpty19484(sg.Servers, child.Keys...)
			}
		}
	}

	for _, gInst := range namedInstances(node.FindChildren("group")) {
		g := relay.Groups[gInst.name]
		if g == nil {
			g = &DHCPRelayGroup{Name: gInst.name}
			relay.Groups[g.Name] = g
		}
		// Inline keys (#1797 dual-AST): "group lan interface ge-0/0/0.0;"
		// packs the properties in the instance tail.
		keys := instanceValueTail(gInst.node, gInst.name)
		for i := 0; i < len(keys); i++ {
			switch keys[i] {
			case "interface":
				// Multi-value (#1813): consume every following token up
				// to the next recognized property keyword —
				// `group lan interface [ a b ];` packs all interfaces
				// inline. `overrides` MUST be a boundary keyword
				// (#2076) so a flat-set
				// `group g interface ge-0/0/0.0 overrides always-broadcast`
				// does not swallow `overrides`/`always-broadcast` into
				// the interface list.
				for i+1 < len(keys) && keys[i+1] != "interface" &&
					keys[i+1] != "active-server-group" &&
					keys[i+1] != "overrides" {
					i++
					g.Interfaces = appendUniqueNonEmpty19484(g.Interfaces, keys[i])
				}
			case "active-server-group":
				if i+1 < len(keys) && keys[i+1] != "interface" &&
					keys[i+1] != "active-server-group" &&
					keys[i+1] != "overrides" {
					i++
					if keys[i] != "" {
						g.ActiveServerGroup = keys[i]
					}
				}
			case "overrides":
				// Inline flat-set spelling (#2076):
				// `group g overrides always-broadcast`. Consume the
				// override sub-keywords until the next group property.
				// #4309: forward-only / relay-agent-option are flags;
				// maximum-hop-count consumes a following value token.
				for i+1 < len(keys) && keys[i+1] != "interface" &&
					keys[i+1] != "active-server-group" &&
					keys[i+1] != "overrides" {
					i++
					switch keys[i] {
					case "always-broadcast":
						g.AlwaysBroadcast = true
					case "forward-only":
						g.ForwardOnly = true
					case "relay-agent-option":
						g.RelayAgentOption = true
					case "trust-option-82":
						g.TrustOption82 = true
					case "maximum-hop-count":
						if i+1 < len(keys) {
							i++
							if n, err := strconv.Atoi(keys[i]); err == nil {
								g.MaximumHopCount = n
							}
						}
					case "maximum-packet-rate":
						if i+1 < len(keys) {
							i++
							if n, err := strconv.Atoi(keys[i]); err == nil {
								g.MaximumPacketRate = n
							}
						}
					}
				}
			}
		}
		for _, prop := range gInst.node.Children {
			switch prop.Name() {
			case "interface":
				// Multi-value spellings (#1813): bracketed
				// `interface [ a b ];` packs all interfaces into
				// Keys[1:] (flat-set replay may carry trailing values
				// as children); braced block `interface { a; b; }`
				// holds one child per interface. nodeVal kept only the
				// first of each. The member list itself is read by the
				// shared dhcpRelayGroupInterfaces (#17205) so the v4
				// compiler, the v6 compiler and the v6 gate judge the
				// same tokens.
				g.Interfaces = appendUniqueNonEmpty19484(g.Interfaces, dhcpRelayGroupInterfaces(prop)...)
			case "active-server-group":
				if v := nodeVal(prop); v != "" {
					g.ActiveServerGroup = v
				}
			case "overrides":
				// Block form (#2076): `overrides { always-broadcast; }`.
				// #4309 adds forward-only / relay-agent-option (flags) and
				// maximum-hop-count (value). Each may appear as a child node
				// OR ride in Keys[1:] when the override block collapses to
				// inline values.
				// #8939: split a packed run first. `overrides always-broadcast
				// forward-only maximum-hop-count 4` is ONE child node carrying
				// all three on its Keys, so this loop read the first and
				// dropped the rest — a relay that broadcasts but does not
				// forward-only, with no error to notice.
				for _, oc := range expandFlatRun(prop.Children, dhcpRelayOverridesSchema8939()) {
					switch oc.Name() {
					case "always-broadcast":
						g.AlwaysBroadcast = true
					case "forward-only":
						g.ForwardOnly = true
					case "relay-agent-option":
						g.RelayAgentOption = true
					case "trust-option-82":
						g.TrustOption82 = true
					case "maximum-hop-count":
						if v := nodeVal(oc); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								g.MaximumHopCount = n
							}
						}
					case "maximum-packet-rate":
						if v := nodeVal(oc); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								g.MaximumPacketRate = n
							}
						}
					}
				}
				for i := 1; i < len(prop.Keys); i++ {
					switch prop.Keys[i] {
					case "always-broadcast":
						g.AlwaysBroadcast = true
					case "forward-only":
						g.ForwardOnly = true
					case "relay-agent-option":
						g.RelayAgentOption = true
					case "trust-option-82":
						g.TrustOption82 = true
					case "maximum-hop-count":
						if i+1 < len(prop.Keys) {
							i++
							if n, err := strconv.Atoi(prop.Keys[i]); err == nil {
								g.MaximumHopCount = n
							}
						}
					case "maximum-packet-rate":
						if i+1 < len(prop.Keys) {
							i++
							if n, err := strconv.Atoi(prop.Keys[i]); err == nil {
								g.MaximumPacketRate = n
							}
						}
					}
				}
			}
		}
	}

	fo.DHCPRelay = relay
	return nil
}

// dhcpRelayExpandPacked16580 expands a packed run that arrives as a
// single child, as a SetPath-nested chain under `active-server-group`
// (`active-server-group G1 server-group G2 10.0.0.2`, #19200), or as
// the relay node's own tail beyond its first statement into the braced
// shape. Only runs whose head (and, when nested, every hoisted child)
// is a known relay statement are expanded; anything else is returned
// unchanged so malformed blocks and unknown tokens stay exactly as
// authored for the gates.
func dhcpRelayExpandPacked16580(node *Node) *Node {
	if node == nil {
		return node
	}
	if len(node.Keys) > 2 {
		if expanded := dhcpRelayV4PackedNode16580(node, 1); len(expanded.Children) > 1 ||
			(len(expanded.Children) == 1 && len(node.Children) > 0) {
			out := &Node{Keys: []string{"dhcp-relay"}}
			out.Children = append(out.Children, expanded.Children...)
			for _, ch := range node.Children {
				out.Children = append(out.Children, dhcpRelayExpandChild19200(ch)...)
			}
			return out
		}
	}
	needs := false
	for _, ch := range node.Children {
		if dhcpRelayChildNeedsExpand19200(ch) {
			needs = true
			break
		}
	}
	if !needs {
		return node
	}
	out := &Node{Keys: append([]string(nil), node.Keys...)}
	for _, ch := range node.Children {
		out.Children = append(out.Children, dhcpRelayExpandChild19200(ch)...)
	}
	return out
}

func dhcpRelayKnownStmt19200(tok string) bool {
	switch tok {
	case "active-server-group", "server-group", "group":
		return true
	}
	return false
}

// dhcpRelayPackedKeysValid19200 reports whether keys parses strictly into
// known DHCPv4 relay statements with valid arities and ZERO unknown tokens
// (no `default:` remainder in dhcpRelayV4PackedNode16580).
func dhcpRelayPackedKeysValid19200(keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	for i := 0; i < len(keys); {
		switch keys[i] {
		case "active-server-group":
			if i+1 >= len(keys) || dhcpRelayKnownStmt19200(keys[i+1]) {
				return false
			}
			i += 2
		case "server-group":
			if i+1 >= len(keys) || dhcpRelayKnownStmt19200(keys[i+1]) {
				return false
			}
			i += 2
			for i < len(keys) && !dhcpRelayKnownStmt19200(keys[i]) {
				i++
			}
		case "group":
			if i+1 >= len(keys) || dhcpRelayKnownStmt19200(keys[i+1]) {
				return false
			}
			i += 2
			for i < len(keys) && keys[i] != "server-group" && keys[i] != "group" {
				i++
			}
		default:
			return false
		}
	}
	return true
}

// dhcpRelayNestedRun19200 reports whether ch is a SetPath-nested flat-set run
// headed by `active-server-group <name>` whose own Keys and every hoisted
// descendant parse strictly as known relay statements (zero unknown tokens).
// `server-group` heads are deliberately NOT hoisted here: a trailing
// `active-server-group` on a flat `server-group <name> <ip> ...` line lands in
// server-group's IP list and fails closed at #11693 rather than risking
// splitting server address tokens.
func dhcpRelayNestedRun19200(ch *Node) bool {
	if ch == nil || len(ch.Keys) < 2 || len(ch.Children) == 0 || ch.Keys[0] != "active-server-group" {
		return false
	}
	if !dhcpRelayPackedKeysValid19200(ch.Keys) {
		return false
	}
	for _, grand := range ch.Children {
		if grand == nil || len(grand.Keys) == 0 || !dhcpRelayKnownStmt19200(grand.Keys[0]) {
			return false
		}
		if grand.Keys[0] == "active-server-group" {
			if len(grand.Keys) < 2 || !dhcpRelayPackedKeysValid19200(grand.Keys) {
				return false
			}
			if len(grand.Children) > 0 && !dhcpRelayNestedRun19200(grand) {
				return false
			}
		} else if len(grand.Keys) > 2 && !dhcpRelayPackedKeysValid19200(grand.Keys) {
			return false
		}
	}
	return true
}

func dhcpRelayChildNeedsExpand19200(ch *Node) bool {
	if ch == nil || len(ch.Keys) == 0 {
		return false
	}
	if len(ch.Children) == 0 && len(ch.Keys) > 2 && dhcpRelayKnownStmt19200(ch.Keys[0]) {
		return dhcpRelayPackedKeysValid19200(ch.Keys)
	}
	return dhcpRelayNestedRun19200(ch)
}

func dhcpRelayExpandChild19200(ch *Node) []*Node {
	if ch == nil {
		return nil
	}
	if len(ch.Keys) == 0 {
		return []*Node{ch}
	}
	if len(ch.Children) == 0 && len(ch.Keys) > 2 && dhcpRelayKnownStmt19200(ch.Keys[0]) && dhcpRelayPackedKeysValid19200(ch.Keys) {
		return dhcpRelayV4PackedNode16580(ch, 0).Children
	}
	if dhcpRelayNestedRun19200(ch) {
		var out []*Node
		if len(ch.Keys) > 2 {
			out = append(out, dhcpRelayV4PackedNode16580(ch, 0).Children...)
		} else {
			head := &Node{
				Keys:       append([]string(nil), ch.Keys...),
				IsLeaf:     true,
				Annotation: ch.Annotation,
				Inactive:   ch.Inactive,
				Line:       ch.Line,
				Column:     ch.Column,
			}
			head.copyKeyProvenance(ch)
			out = append(out, head)
		}
		for _, grand := range ch.Children {
			out = append(out, dhcpRelayExpandChild19200(grand)...)
		}
		return out
	}
	return []*Node{ch}
}

// dhcpRelayV4PackedNode16580 turns a fully packed
// `forwarding-options dhcp-relay <tail>;` key tail into the braced
// Node shape compileDHCPRelay consumes. Mirrors
// dhcpRelayV6PackedNode9553: group/server-group boundaries split
// the tail, group properties stay packed on the group node (the
// existing inline-keys reader handles them), and unknown tokens
// stay visible as children so no remainder is silently dropped
// beyond what the packed braced spelling itself would lose.
func dhcpRelayV4PackedNode16580(src *Node, offset int) *Node {
	keys := src.Keys[offset:]
	relay := &Node{Keys: []string{"dhcp-relay"}}
	for i := 0; i < len(keys); {
		tok := keys[i]
		switch tok {
		case "server-group":
			if i+1 >= len(keys) {
				relay.Children = append(relay.Children, &Node{Keys: []string{tok}, IsLeaf: true})
				i++
				continue
			}
			n := &Node{Keys: []string{"server-group", keys[i+1]}}
			i += 2
			for i < len(keys) && keys[i] != "server-group" && keys[i] != "group" && keys[i] != "active-server-group" {
				n.Children = append(n.Children, &Node{Keys: []string{keys[i]}, IsLeaf: true})
				i++
			}
			relay.Children = append(relay.Children, n)
		case "group":
			if i+1 >= len(keys) {
				relay.Children = append(relay.Children, &Node{Keys: []string{tok}, IsLeaf: true})
				i++
				continue
			}
			n := &Node{Keys: []string{"group", keys[i+1]}}
			i += 2
			valuesStart := i
			for i < len(keys) && keys[i] != "server-group" && keys[i] != "group" {
				i++
			}
			for j := valuesStart; j < i; j++ {
				n.appendKey(keys[j], src.KeyQuoted(offset+j), src.KeyBracketed(offset+j))
			}
			relay.Children = append(relay.Children, n)
		case "active-server-group":
			if i+1 < len(keys) {
				n := &Node{
					Keys:       []string{tok, keys[i+1]},
					IsLeaf:     true,
					Annotation: src.Annotation,
					Inactive:   src.Inactive,
					Line:       src.Line,
					Column:     src.Column,
				}
				relay.Children = append(relay.Children, n)
				i += 2
			} else {
				n := &Node{
					Keys:       []string{tok},
					IsLeaf:     true,
					Annotation: src.Annotation,
					Inactive:   src.Inactive,
					Line:       src.Line,
					Column:     src.Column,
				}
				relay.Children = append(relay.Children, n)
				i++
			}
		default:
			relay.Children = append(relay.Children, &Node{Keys: []string{tok}, IsLeaf: true})
			i++
		}
	}
	return relay
}

// IsUsableDHCPRelayV4ServerIP reports whether ip can be used as a DHCPv4
// relay's upstream unicast server. The strict validator and runtime share
// this predicate so tolerant and peer-synced configurations get the same belt.
func IsUsableDHCPRelayV4ServerIP(ip net.IP) bool {
	return ip != nil && ip.To4() != nil && !ip.IsUnspecified() &&
		!ip.IsMulticast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

// validateDHCPRelayV4Config11693 rejects DHCPv4 relay configurations whose
// active server-group cannot send to a usable IPv4 unicast server.
func validateDHCPRelayV4Config11693(relay *DHCPRelayConfig) error {
	if relay == nil {
		return nil
	}

	serverGroupNames := make([]string, 0, len(relay.ServerGroups))
	for name := range relay.ServerGroups {
		serverGroupNames = append(serverGroupNames, name)
	}
	sort.Strings(serverGroupNames)
	for _, name := range serverGroupNames {
		sg := relay.ServerGroups[name]
		if sg == nil || len(sg.Servers) == 0 {
			return fmt.Errorf("forwarding-options dhcp-relay server-group %q: at least one IPv4 server is required (#11693)", name)
		}
		for _, raw := range sg.Servers {
			ip := net.ParseIP(raw)
			if !IsUsableDHCPRelayV4ServerIP(ip) {
				return fmt.Errorf("forwarding-options dhcp-relay server-group %q: %q is not a usable IPv4 unicast server address (#11693)", name, raw)
			}
		}
	}

	groupNames := make([]string, 0, len(relay.Groups))
	for name := range relay.Groups {
		groupNames = append(groupNames, name)
	}
	sort.Strings(groupNames)
	for _, name := range groupNames {
		group := relay.Groups[name]
		if group == nil {
			return fmt.Errorf("forwarding-options dhcp-relay group %q: group definition is empty (#11693)", name)
		}
		serverGroupName := group.ActiveServerGroup
		if serverGroupName == "" {
			serverGroupName = relay.ActiveServerGroup
		}
		if serverGroupName == "" {
			return fmt.Errorf("forwarding-options dhcp-relay group %q: active-server-group is required (#11693)", name)
		}
		sg := relay.ServerGroups[serverGroupName]
		if sg == nil || len(sg.Servers) == 0 {
			return fmt.Errorf("forwarding-options dhcp-relay group %q: active server-group %q is undefined or empty (#11693)", name, serverGroupName)
		}
	}
	return nil
}

// eventAttributesMatchExprs extracts every `attributes-match` expression an
// event-policy match node carries, across BOTH parser AST shapes (#6659 — the
// event-options instance of the #2419 dual-shape class).
//
// NOTE for anyone auditing this class: the one-sidedness runs in BOTH
// directions. This arm read Children and never Keys[1:], so its PACKED-LEAF
// spelling compiled to nothing while the block spelling worked. Other arms have
// the MIRROR bug — the CoS code-points collector reads Keys[1:] plus the inline
// tail and never Children, so its hierarchical BLOCK spelling is the broken one.
// Searching for "looks like a nodeVal call" finds only the first direction.
// Check every leaf by compiling BOTH spellings and comparing.
//
// The UNIT here is a whole EXPRESSION (`<event>.<attribute> matches <value>`),
// not a token, so firewallMatchValues is the WRONG reader: it would split one
// constraint into three bogus ones. The two shapes:
//
//   - block / flat-set  `attributes-match { e.owner matches Comcast; }`
//     (and `set ... attributes-match e.owner matches Comcast`)
//     → one CHILD per expression, its Keys carrying the tokens. Joining each
//     child's Keys yields the expression. This shape already worked.
//   - packed leaf       `attributes-match e.owner matches Comcast;`
//     → NO children; the whole expression rides on the node's own Keys after
//     the keyword. Reading only Children compiled ZERO constraints.
//   - bracket list      `attributes-match [ "e.a matches X" "e.b matches Y" ];`
//     → NO children either; the lexer strips the brackets and each QUOTED
//     member is ONE token, so the members collapse onto Keys[1:] side by side.
//     Joining that tail would fuse two constraints into one impossible regex.
//
// Hence the two rules below, which are about the two ways a tail can be
// spelled, not about two different leaves:
//
//   - CHILDREN WIN. When the node has children they are the whole expression
//     list and the node's OWN tail is ignored — verbatim master behaviour,
//     because master read Children and nothing else. `attributes-match bogus {
//     "e.owner matches X"; }` parses as Keys=["attributes-match","bogus"] with
//     one child; master ignored `bogus` and committed, so promoting it into a
//     constraint here would REJECT (as a malformed match expression) a
//     configuration that committed before #6659. Widening a read must not
//     invent a rejection out of a token the previous reader discarded.
//   - Every token GROUP — the node's own tail, and each child's Keys — is
//     split by eventMultiWordLeafValues, because a bracketed list can land in
//     EITHER place depending on which parser ran. A bracketed list mixing a
//     well-formed member with a bare garbage token therefore yields the
//     garbage token as its own (malformed) expression and strict commit
//     rejects it — that is the #6659 fail-closed conversion, not a new
//     invented rejection, because master compiled NOTHING from any packed
//     tail and so let the whole list fail open.
//
// Dropping the constraints is a FAIL-OPEN: an event policy with no
// attributes-match fires on every occurrence of the event rather than the
// narrower set the operator wrote. It also bypassed
// ValidateEventAttributesMatchStrict — a packed-leaf expression naming an unknown
// field committed clean because the compiler never produced it.
// #6673: an authored-but-EMPTY expression is kept, not skipped. Before #6659
// the block spelling appended strings.Join(amChild.Keys, " ") unconditionally,
// so `attributes-match { ""; e1.owner matches X; }` produced an "" entry and
// ValidateEventAttributesMatchStrict HARD-REJECTED it at strict commit as a malformed
// match expression. Filtering it out silently accepted that config instead —
// converting a fail-CLOSED commit gate into a fail-OPEN one, which is the exact
// defect class this arm was widened to fix. The packed spelling now behaves the
// same way (the parity this helper exists for), so `attributes-match "";` is
// rejected too; the tolerant load / peer-sync path downgrades both to a warning
// and still boots. A bare `attributes-match;` carrying no value slot at all
// remains "no constraint authored" and is untouched.
//
// Stored VERBATIM — deliberately no strings.TrimSpace. The lexer preserves
// whitespace INSIDE a quoted token, so master's BLOCK spelling compiled the
// padded form and so does this. #6673: trimming would NOT rewrite the persisted
// config — configstore writes the AST candidate tree (store_commit.go
// writeActive -> db.go writeTreeMarked) and this reader returns new strings. It
// changes the COMPILED policy and its consumers: policySemanticRevision (which
// re-arms the engine), `show event-options`, and the quoted diagnostic.
func eventAttributesMatchExprs(child *Node) []string {
	// Block / flat-set: one expression per child, and the node's own tail is
	// the identifier slot master discarded. Do not promote it (#6673 fold).
	if len(child.Children) > 0 {
		exprs := make([]string, 0, len(child.Children))
		for _, amChild := range child.Children {
			exprs = append(exprs, eventMultiWordLeafValues(amChild, 0)...)
		}
		return exprs
	}
	if len(child.Keys) < 2 {
		// No value slot at all (`attributes-match;`): no constraint authored.
		return nil
	}
	// Packed leaf or bracket list. A one-token tail is the same either way, so
	// an authored-but-EMPTY expression still reaches the strict gate.
	return eventMultiWordLeafValues(child, 1)
}

// eventMultiWordLeafValues splits ONE token group — a node's own Keys tail
// (from > 0) or a single child's whole Keys (from == 0) — into the values it
// carries (#6673 fold).
//
// Both event-options leaves in this file (`attributes-match` and `then
// change-configuration commands`) hold values that are themselves MULTI-WORD
// strings, so "how many values are in this group" cannot be answered by
// counting tokens: `[ "set a b" "delete c" ]` is two values in two tokens,
// while `set system host-name foo` is ONE value in four. What separates them is
// which tokens the operator QUOTED, and that is a property of the source
// TOKEN KIND, not of the token's text — so this reader takes the *Node and
// consults its recorded provenance (Node.KeysQuoted, populated by parseKeys for
// the hierarchical spelling and by SetPathQuoted for the flat-set one) rather
// than re-deriving it from the strings.
//
// It is applied to the CHILDREN as well as the tail, and that is the whole
// point of hoisting it out of the tail branch. Which of the two places a
// bracketed list lands in depends on WHICH PARSER RAN, not on what the operator
// wrote. The hierarchical parser collapses `commands [ "a" "b" ];` onto the
// node's own Keys; ParseSetCommand + SetPath puts the identical list on ONE
// CHILD's Keys, because neither leaf declares `multi: true` in setSchema (the
// flag that would make SetPath absorb a bracket onto the node's own tail).
// Splitting only the tail therefore fixed the hierarchical spelling and left
// the flat-set spelling fusing every member into one string — see
// TestEventChangeConfigCommands6659/flat-set_bracket_list.
//
// The decision is taken on the FIRST token of the group, because the two
// ambiguous mixtures pull in OPPOSITE directions and only the first token
// separates them:
//
//   - `commands set system host-name "foo bar"` — a quoted VALUE inside an
//     otherwise bare statement, tokens [set system host-name "foo bar"]. That
//     is ONE command; an "any token is quoted" rule would shatter it into four.
//     The first token is bare, so: join.
//   - `commands [ "set a b" bogus ]` — a quoted member beside a bare one. That
//     is a LIST whose second member is garbage; joining would fuse the garbage
//     onto a valid command and hand eventengine.classifyPlan a plausible-
//     looking set path to apply. The first token is quoted, so: split, and the
//     bare member reaches classifyPlan alone, fails its set/delete prefix check
//     and rejects the WHOLE batch. Fail-closed, which is the direction a
//     genuinely ambiguous authoring must take.
//
// A single-token group is identical under both rules, so the choice only ever
// decides a group of two or more.
//
// WHY PROVENANCE AND NOT TEXT. The rule this replaced asked whether the first
// token CONTAINED A SPACE or was EMPTY, on the reasoning that the lexer never
// leaves a space inside a bare word. That is sound as far as it goes, but it is
// an implication in one direction only: every space-bearing token was quoted,
// while a quoted token need not bear a space. A quoted ONE-WORD first member —
// `commands [ "set" "system host-name pwned" ]` — has neither a space nor
// emptiness, so it read as bare and the list JOINED into
// `set system host-name pwned`: a syntactically perfect command that passes
// classifyPlan's `set ` prefix check, parses, and is APPLIED. The authoring the
// operator wrote (a bare `set` member) is exactly the one the fail-closed path
// above exists to reject. No refinement of the text test can fix this, because
// the two authorings produce byte-identical tokens; only the token kind
// distinguishes them.
//
// WHEN PROVENANCE IS ABSENT the old text rule is used unchanged, which is a
// deliberate non-regression rather than a second guess. A node carries no
// KeysQuoted when it was synthesized by the compiler, or when it was
// deserialized from a config DB written before this change. Treating "no
// provenance" as "all bare" would be a false claim in the fail-OPEN direction;
// treating it as "all quoted" would SPLIT `commands set system host-name
// "foo bar"` and silently break a working remediation across an upgrade. The
// text rule is what those trees were already evaluated under, so it is the only
// answer that changes nothing for them. Note this is not a widening: for a
// group that genuinely has no quoted token the two rules AGREE by construction,
// since a bare word can be neither empty nor space-bearing — which is also why
// setKeysQuoted may collapse an all-false mask to nil without losing anything.
//
// Residual, unchanged and deliberately not chased: a bracket list whose members
// are ALL single bare-looking words (`[ seta setb ]`) is indistinguishable from
// one unquoted value and joins. Provenance does not help here — both authorings
// have zero quoted tokens and the AST does not record the brackets themselves.
// Every well-formed value of both leaves contains a space (a command carries its
// `set `/`delete ` prefix, an expression carries " matches "), so a group that
// reaches this case is malformed either way, and joining sends it to the same
// gate (classifyPlan's prefix check / ValidateEventAttributesMatchStrict) that
// the split would.
//
// Residual, KNOWN AND NARROWER THAN THE ABOVE: a tree that reaches this reader
// with no provenance is still decided by the text rule, so the fused-member
// read survives for (a) an event policy authored BEFORE this change and still
// sitting in the persisted config DB — until the operator re-authors the
// `commands` line, at which point SetPathQuoted stamps provenance — and (b) any
// future caller that builds these nodes by hand. The serialize/re-parse paths
// (HA config sync, `show | display set` replay, load merge, archive) are NOT in
// this set: keyNeedsAuthoredQuote re-emits the authored quotes that decide the
// grouping, so a round-tripped tree re-parses with the same provenance it had.
func eventMultiWordLeafValues(n *Node, from int) []string {
	if n == nil || from < 0 || from >= len(n.Keys) {
		return nil
	}
	tokens := n.Keys[from:]
	if n.KeysHaveQuoteProvenance() {
		if n.KeyQuoted(from) {
			return append([]string(nil), tokens...)
		}
		return []string{strings.Join(tokens, " ")}
	}
	// No provenance recorded for this node — fall back to the text rule these
	// trees were already evaluated under. See "WHEN PROVENANCE IS ABSENT".
	if tokens[0] == "" || strings.Contains(tokens[0], " ") {
		return append([]string(nil), tokens...)
	}
	return []string{strings.Join(tokens, " ")}
}

// eventChangeConfigCommands extracts every `then change-configuration commands`
// entry, across BOTH parser AST shapes (#6659).
//
// It stays a separate reader from eventAttributesMatchExprs above because the
// two arms differ in what they do with an authored EMPTY value and in which
// gate catches a malformed one — but the TOKEN BOUNDARY is now one shared rule
// (eventMultiWordLeafValues), applied identically to the tail and to each
// child. Verified against the actual parsed ASTs:
//
//   - CHILD form   `commands { "set system host-name foo"; "delete ..."; }`
//     → one child per command. A QUOTED command lexes to a single Key; an
//     UNQUOTED one (`set system host-name foo;`) lexes to Keys=["set","system",
//     "host-name","foo"], so the child's Keys must be JOINED. The pre-#6659
//     reader took child.Name() (Keys[0]) and truncated an unquoted command to
//     its first word — `set` — which is not a command at all.
//   - PACKED form  `commands "set system host-name foo";` → Keys=["commands",
//     "<cmd>"], and `commands [ "cmd1" "cmd2" ]` → Keys=["commands","cmd1",
//     "cmd2"]. Reading only Children compiled zero remediation commands.
//   - FLAT-SET bracket. `set … commands [ "cmd1" "cmd2" ]` is the SAME list as
//     the packed form, but SetPath puts it on ONE CHILD's Keys instead of the
//     node's own. #6673 fold: that is why the boundary rule cannot live in the
//     tail branch — splitting the tail and joining the children fixed one
//     operator's spelling and left the other's fusing into a single string.
//
// #6673 fold: CHILDREN WIN, exactly as in eventAttributesMatchExprs and for
// exactly the same reason. `commands bogus { "set system host-name foo"; }`
// parses as Keys=["commands","bogus"] with one child. Master read Children and
// nothing else, so it ignored `bogus` and the remediation RAN. Emitting both
// hands eventengine.classifyPlan a token that matches neither the `set ` nor
// the `delete ` prefix, and classifyPlan rejects the WHOLE batch (`return nil,
// false`) — HandleEvent then discards it. Both trees accept the configuration;
// only the widened read makes the remediation inert. A tail is read ONLY when
// the node has no children, which is the shape where master compiled nothing at
// all (the #6659 fail-open this helper exists to close).
// #6673: an authored-but-EMPTY command is kept, not skipped — but for a
// DIFFERENT reason than eventAttributesMatchExprs above, and the obvious guess
// is wrong. Before #6659 the block spelling appended cmdChild.Name()
// unconditionally, so `commands { ""; "set system host-name foo"; }` compiled
// to ["", "set …"]. Keeping the entry is OUTPUT PARITY with that, NOT a
// fail-closed gate: unlike attributes-match, nothing downstream rejects an empty
// command. eventengine.classifyPlan opens with `cmd = strings.TrimSpace(cmd);
// if cmd == "" { continue }` — present since the engine's first commit — so it
// is SKIPPED and the batch yields the same typed plan either way (driven
// directly: ["", "set …"] gives ok=true, one op). It is still not unobservable,
// which is why this reader must not decide it away: policySemanticRevision
// hashes EVERY ThenCommands entry (authoring or removing the empty re-arms the
// policy, exactly as on master) and `show event-options` prints the list
// verbatim (pkg/cli/cli_show_routing.go, pkg/grpcapi/server_show_events.go).
// Filtering would diverge the compiled policy from master's on both surfaces
// while changing nothing about what the batch executes; whether an empty command
// is meaningless is the consumer's call, and the consumer already makes it.
// Commands are likewise stored VERBATIM — no TrimSpace, same reasoning,
// classifyPlan trims them itself. A `commands;` with no value slot still
// contributes nothing.
func eventChangeConfigCommands(cmdsNode *Node) []string {
	return eventChangeConfigCommandValues(cmdsNode, 1)
}

// eventChangeConfigCommandValues reads either a packed `commands <values>`
// tail (from identifies the first value) or a block body. Children win over
// tails, matching eventChangeConfigCommands' historical selection rule.
func eventChangeConfigCommandValues(cmdsNode *Node, from int) []string {
	if cmdsNode == nil {
		return nil
	}
	if len(cmdsNode.Children) > 0 {
		cmds := make([]string, 0, len(cmdsNode.Children))
		for _, cmdChild := range cmdsNode.Children {
			cmds = append(cmds, eventMultiWordLeafValues(cmdChild, 0)...)
		}
		return cmds
	}
	if from < 0 || from >= len(cmdsNode.Keys) {
		return nil
	}
	return eventMultiWordLeafValues(cmdsNode, from)
}

// eventThenChangeConfigCommands reads the one action `then` carries in both
// parser shapes. A bare `then` has change-configuration child nodes; an
// elided `then change-configuration` packs the action on then.Keys and its
// Children (if any) are that action's body. In either case, commands can be
// packed on that node's tail or stored as children.
func eventThenChangeConfigCommands(thenNode *Node) []string {
	if thenNode == nil {
		return nil
	}
	var commands []string
	if len(thenNode.Keys) >= 2 {
		if thenNode.Keys[1] != "change-configuration" {
			return nil
		}
		if len(thenNode.Keys) >= 3 {
			if thenNode.Keys[2] == "commands" {
				commands = append(commands, eventChangeConfigCommandValues(thenNode, 3)...)
			}
			return commands
		}
		for _, commandsNode := range thenNode.FindChildren("commands") {
			commands = append(commands, eventChangeConfigCommands(commandsNode)...)
		}
		return commands
	}
	for _, changeConfigNode := range thenNode.FindChildren("change-configuration") {
		if changeConfigNode == nil {
			continue
		}
		if len(changeConfigNode.Keys) >= 2 {
			if changeConfigNode.Keys[1] == "commands" {
				commands = append(commands,
					eventChangeConfigCommandValues(changeConfigNode, 2)...)
			}
			continue
		}
		for _, commandsNode := range changeConfigNode.FindChildren("commands") {
			commands = append(commands, eventChangeConfigCommands(commandsNode)...)
		}
	}
	return commands
}

// eventOptionsPackedPolicySchema is a compiler-only view: packedBody needs
// the one-token arity of events and quoted commands to split a fully packed
// policy run. Keep these hints off schemaEventOptions itself so flat-set
// SetPath behavior for the existing list leaves is unchanged.
var eventOptionsPackedPolicySchema = func() *schemaNode {
	base := schemaEventOptions.children["policy"]
	if base == nil {
		return nil
	}
	cloneChildren := func(children map[string]*schemaNode) map[string]*schemaNode {
		cloned := make(map[string]*schemaNode, len(children))
		for name, child := range children {
			cloned[name] = child
		}
		return cloned
	}
	policy := *base
	policy.children = cloneChildren(base.children)

	events := *policy.children["events"]
	events.args = 1
	events.multi = true
	policy.children["events"] = &events

	then := *policy.children["then"]
	then.children = cloneChildren(then.children)
	changeConfig := *then.children["change-configuration"]
	changeConfig.children = cloneChildren(changeConfig.children)
	commands := *changeConfig.children["commands"]
	commands.args = 1
	commands.multi = true
	changeConfig.children["commands"] = &commands
	then.children["change-configuration"] = &changeConfig
	policy.children["then"] = &then
	return &policy
}()

func compileEventOptions(node *Node, policies *[]*EventPolicy) error {
	// #4423 L1: two same-named policy stanzas must MERGE into one policy, not
	// coexist as duplicates. Flat-set / display-set config already merges (the
	// AST collapses same-keyed siblings), but a hierarchical config with two
	// `policy foo { ... }` blocks yields two separate nodes here. Left
	// unmerged they produce two EventPolicy structs with the same Name; the
	// engine keys its runtime/cooldown/semRev maps by Name, so the second
	// clobbers the first's revision and the first policy's remediation is then
	// silently dropped as "policy redefined" at commit. Accumulate by name so
	// both AST shapes behave identically and match Junos merge semantics.
	byName := make(map[string]*EventPolicy, len(*policies))
	for _, existing := range *policies {
		if existing != nil && existing.Name != "" {
			byName[existing.Name] = existing
		}
	}
	for _, pInst := range namedInstances(node.FindChildren("policy")) {
		ep := byName[pInst.name]
		if ep == nil {
			ep = &EventPolicy{
				Name: pInst.name,
			}
			byName[pInst.name] = ep
			*policies = append(*policies, ep)
		}

		// #18414: a fully packed `policy p events ... then ...` stores
		// the property run on its own Keys. Normalize it through packedBody
		// so ordinary property readers handle it exactly like a braced
		// policy. If a command-bearing run leaves the schema grammar before
		// expansion, reject it by name rather than compiling a silent no-op.
		policyNode := packedBody(pInst.node, eventOptionsPackedPolicySchema)
		if eventOptionsKeysMayHaveCommands9984(pInst.node.Keys) &&
			policyNode == pInst.node {
			return fmt.Errorf("policy %q: fully packed change-configuration commands "+
				"could not be bound safely; use a braced policy body (#18414)",
				pInst.name)
		}
		for _, child := range policyNode.Children {
			switch child.Name() {
			case "events":
				// `events` is the trigger set of the policy, so a lost value is
				// the fail-SILENT direction: the automation the operator
				// configured never runs for part of what they asked for.
				//
				// The old read covered both sides of the AST — Keys[1:] for the
				// hierarchical bracket and packed spellings, one value per child
				// for the block and flat-set-repeated ones — exactly as
				// CLAUDE.md prescribes, and STILL dropped (#7126). `events` is
				// not marked `multi: true` in setSchema, so SetPath files
				// `set … events [ ev_one ev_two ]` as ONE child whose Keys hold
				// BOTH names; evtChild.Name() is Keys[0] and returned only
				// ev_one. Reading Children is not reading every KEY of each
				// child. plainListValues reads both sides AND every key.
				ep.Events = append(ep.Events, plainListValues(child)...)
			case "within":
				w := &EventWithin{}
				if v := nodeVal(child); v != "" {
					if n, err := strconv.Atoi(v); err == nil {
						w.Seconds = n
					}
				}
				// #6771: FindChildrEN on BOTH levels, and LAST wins — the same
				// rule #6714 applied to `then change-configuration commands`
				// two cases below, for the same reason. The hierarchical parser
				// keeps repeated same-keyed statements as SIBLINGS
				// (parseStatements), and SetPath does the same for a repeated
				// flat `set`: `trigger on 3` followed by `trigger on 9` yields
				// TWO leaf children under one `trigger` node (measured).
				//
				// FindChild returned the FIRST, so the later value was silently
				// dropped and the operator got 3 where Junos — which REPLACES a
				// single-valued leaf on a later set — gives 9. It committed
				// clean with zero warnings.
				//
				// No warning is emitted for the duplicate: re-setting a leaf is
				// ordinary operator behaviour and every override would trip it.
				// Taking the last value IS the Junos semantic, so honouring it
				// is the whole fix.
				for _, trigNode := range child.FindChildren("trigger") {
					// trigger on N or trigger until N
					for i := 1; i < len(trigNode.Keys)-1; i++ {
						switch trigNode.Keys[i] {
						case "on":
							if n, err := strconv.Atoi(trigNode.Keys[i+1]); err == nil {
								w.TriggerOn = n
							}
						case "until":
							if n, err := strconv.Atoi(trigNode.Keys[i+1]); err == nil {
								w.TriggerUntil = n
							}
						}
					}
					// Also check children. Every sibling is read and the LAST
					// assignment stands, so a re-set overrides rather than
					// being discarded (#6771).
					for _, onNode := range trigNode.FindChildren("on") {
						if v := nodeVal(onNode); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								w.TriggerOn = n
							}
						}
					}
					for _, untilNode := range trigNode.FindChildren("until") {
						if v := nodeVal(untilNode); v != "" {
							if n, err := strconv.Atoi(v); err == nil {
								w.TriggerUntil = n
							}
						}
					}
				}
				ep.WithinClauses = append(ep.WithinClauses, w)
			case "attributes-match":
				ep.AttributesMatch = append(ep.AttributesMatch, eventAttributesMatchExprs(child)...)
			case "plant-class":
				ep.PlantClass = nodeVal(child)
			case "then":
				// hierarchical parser keeps repeated same-keyed statements as
				// SIBLINGS (parseStatements), so
				// `change-configuration { commands "a"; commands "b"; }`
				// arrives as two `commands` nodes and two
				// `change-configuration { ... }` blocks arrive as two nodes.
				// The first-only read compiled command "a" and silently
				// discarded every later one — a remediation action the operator
				// authored that never runs, with nothing on any surface saying
				// so (`show event-options` renders the config back intact).
				//
				// This is spelling-dependent, which is why it survived the
				// #2419 differential gate: the FLAT-SET spelling
				// (`set … commands "a"` / `set … commands "b"`) already kept
				// both, because SetPath merges the repeated leaf into ONE node
				// instead of appending a sibling. Only the brace-authored file
				// dropped — and the gate does not compare the repeated
				// spellings here at all, because setSchema marks `commands`
				// scalar (see docs/config-schema.md).
				// #18414: a brace-elided `then` packs its action onto the
				// then node's own Keys and, when the action body is elided
				// too, the whole `change-configuration commands "..."` run
				// rides on that same tail:
				//   then change-configuration commands "...";
				//   then change-configuration { commands "..."; }
				//   then { change-configuration commands "..."; }
				// FindChildren only sees the bare-then shape, so the packed
				// spellings silently compiled to zero ThenCommands — a policy
				// that triggers and does nothing. Keep the same child-first
				// and token-boundary rules as eventChangeConfigCommands and
				// eventMultiWordLeafValues; only the location differs.
				ep.ThenCommands = append(ep.ThenCommands, eventThenChangeConfigCommands(child)...)
			}
		}
	}
	return nil
}

// compileBridgeDomains parses the bridge-domains AST section into typed
// BridgeDomainConfig structs.
//
// #6687: `vlan-id-list` is the leaf's ONLY validator (setSchema declares none
// for it), and it is read for EVERY authored value rather than slot 0 alone.
// Strict (commit / commit-check) hard-rejects a non-numeric or out-of-range id
// in any slot; lenient (tolerant load / peer-sync) warns and skips that one
// value so a config already persisted under the narrower gate still boots.
// See the value-reading comment below for why both halves had to change
// together.
func compileBridgeDomains(node *Node, bds *[]*BridgeDomainConfig, lenient bool, warnings *[]string) error {
	bdSchema := bridgeDomainSchema9792()
	byName := make(map[string]*BridgeDomainConfig, len(*bds))
	for _, existing := range *bds {
		if existing != nil && existing.Name != "" {
			byName[existing.Name] = existing
		}
	}
	for _, child := range node.Children {
		if child == nil || len(child.Keys) == 0 || isApplyStatementNode(child) {
			continue
		}
		// A bare leaf `bridge-domains { bd0; }` or a leaf whose packed tail
		// was declined by packedBody (`bd0 bogus;`) carries no compiled
		// properties; skip it so declined tails never mint a phantom empty BD.
		// Valid packed leaves (`bd0 domain-type bridge;`, `bd0 routing-interface
		// irb.0;`, `bd0 interface ge-0/0/0.0;`, `bd0 vlan-id-list 100;`) expand
		// through packedBody into non-empty bdBody.Children (#18771).
		bdName := child.Name()
		bdBody := packedBody(child, bdSchema)
		if child.IsLeaf && len(bdBody.Children) == 0 {
			continue
		}
		bdLeaves := expandResolvingRun9792(bdBody, bdSchema) // #9792: expand a lenient-path packed run (#9235).
		bd := byName[bdName]
		isNew := bd == nil
		if isNew {
			bd = &BridgeDomainConfig{
				Name: bdName,
			}
		}

		// Collect VLAN IDs — `vlan-id-list` is a `multi: true` value leaf, so
		// one node can carry several ids and a bridge domain can carry several
		// nodes. The range/parse checks here are the leaf's ONLY validator (it
		// declares none in setSchema), so reading slot 0 alone was both a value
		// DROP and a GATE ESCAPE (#6687 / #6659): `[ 10 99999 ]`,
		// `{ 10; 99999; }` and `set ... vlan-id-list [ 10 99999 ]` all committed
		// CLEAN and compiled VlanIDs=[10], while the identical bad value in slot
		// 0 was correctly REJECTED "out of range (1-4094)". Measured across all
		// five spellings; the bracketed list is the idiomatic Junos one, so the
		// unvalidated path was the COMMON path.
		//
		// multiLeafAuthoredValues is the documented reader for a `multi: true`
		// leaf: it accumulates the node's own Keys[1:] (hierarchical bracket,
		// and — because the multi flag makes SetPath absorb the tail — the
		// flat-set bracket too) AND one value per child (hierarchical block,
		// flat-set repeated). It keeps empty tokens, which a value list must
		// skip: `vlan-id-list;` carries no id at all and is not a parse error.
		//
		// Widening the READ without widening the TOLERANCE would turn a config
		// that committed clean under the old gate into a boot failure after
		// upgrade, so the severity is now split the same way every other
		// AST-level gate in this compiler splits it (see compiler_opts.go):
		// strict rejects, lenient warns and skips the offending value.
		for _, vlanNode := range bdLeaves.FindChildren("vlan-id-list") {
			for _, valStr := range multiLeafAuthoredValues(vlanNode) {
				if valStr == "" {
					continue
				}
				v, err := strconv.Atoi(valStr)
				if err != nil {
					if lenient {
						*warnings = append(*warnings, fmt.Sprintf(
							"bridge-domain %s: invalid vlan-id-list value %q: %v (ignored: value dropped)",
							bdName, valStr, err))
						continue
					}
					return fmt.Errorf("bridge-domain %s: invalid vlan-id-list value %q: %w", bdName, valStr, err)
				}
				if v < 1 || v > 4094 {
					if lenient {
						*warnings = append(*warnings, fmt.Sprintf(
							"bridge-domain %s: vlan-id %d out of range (1-4094) (ignored: value dropped)",
							bdName, v))
						continue
					}
					return fmt.Errorf("bridge-domain %s: vlan-id %d out of range (1-4094)", bdName, v)
				}
				bd.VlanIDs = append(bd.VlanIDs, v)
			}
		}
		// A bridge-domain interface is an explicit port declaration. Keeping
		// every spelling of the multi-value leaf lets the runtime use the
		// configured (interface, VID) pair rather than inferring membership
		// from the VID alone (#11387).
		for _, memberNode := range bdLeaves.FindChildren("interface") {
			bd.Members = append(bd.Members, plainListValues(memberNode)...)
		}

		// Routing interface (e.g. "irb.0")
		for _, riNode := range bdLeaves.FindChildren("routing-interface") {
			bd.RoutingInterface = nodeVal(riNode)
		}

		// Domain type
		for _, dtNode := range bdLeaves.FindChildren("domain-type") {
			bd.DomainType = nodeVal(dtNode)
		}

		// #19575: compile extended bridge-domain options (bridge-options, bvi-mac, L2 filters).
		if err := compileBridgeDomainOptions19575(bdLeaves, bd, lenient, warnings); err != nil {
			return err
		}

		if isNew {
			byName[bdName] = bd
			*bds = append(*bds, bd)
		}
	}
	return nil
}

// dhcpGroupInterfaceValues extracts every interface a `system services
// dhcp-local-server group <g> interface ...` statement names (#6696).
//
// It is NOT firewallMatchValues, and the difference is the whole point.
// `interface` is the one leaf in this subtree that carries per-interface
// Junos MODIFIERS — `interface ge-0/0/0.0 exclude`, `... upgrade-server
// <addr>` — which the schema models as CHILDREN of the leaf so the
// valueList absorber parks them there instead of swallowing the keyword as
// an interface name. A reader that unions Keys[1:] with the children would
// undo exactly that: it would promote `exclude` into the interface list,
// and these names go straight into Kea's interfaces-config.interfaces,
// where one Kea cannot bind takes the whole DHCP server down. The
// spelling-differential gate does not state that direction — it detects a
// DROPPED value, not a PROMOTED modifier. Measured, not assumed: swapping
// in firewallMatchValues here DOES red that gate, but only INDIRECTLY, at
// the modelled `interface <if> <modifier>` sub-leaf sites, which exist
// only because the modifiers are modelled; delete those children and the
// gate goes silent while the promotion is still there. So the
// discrimination has to be right here by construction, and the property is
// stated by a dedicated test.
//
// The shapes are told apart by whether the statement names an interface
// on its own line:
//
//	interface ge-0/0/0.0                     Keys=[interface ge-0/0/0.0]
//	interface [ ge-0/0/0.0 ge-0/0/1.0 ]      Keys=[interface ge-0/0/0.0 ge-0/0/1.0]
//	interface ge-0/0/0.0 { exclude; }        Keys=[interface ge-0/0/0.0]  Children=[exclude]
//	interface { ge-0/0/0.0; ge-0/0/1.0; }    Keys=[interface]             Children=[ge-0/0/0.0, ge-0/0/1.0]
//	interface { ge-0/0/0.0 { exclude; } }    Keys=[interface]             Children=[ge-0/0/0.0->[exclude], ge-0/0/1.0]
//
// With a name on the Keys tail, the tail IS the value list and any child is
// a modifier body. With NO name on the tail, the statement opened a bare
// value block, so the children are values: read every KEY of every child,
// not just each child's name (the #7126 lesson).
//
// The hierarchical parser does NOT descend into the modelled modifier
// children, so a compact statement packs its whole modifier chain onto
// the Keys tail: `interface ge-0/0/0.0 exclude upgrade-server 192.0.2.9;`
// is Keys=[interface ge-0/0/0.0 exclude upgrade-server 192.0.2.9] with no
// children. dhcpPackedInterfaces parses that chain properly: interface
// names are the tokens before the first known modifier keyword, each
// modifier then consumes its schema arity, and a chain containing
// `exclude` yields no interfaces at all. Modifier keywords and their
// arguments are never emitted as interface names — the pre-fold reader
// did exactly that for any chain where `exclude` was not the last token.
//
// #16004: `exclude` is honoured, not merely parked. An interface carrying
// an `exclude` child (or packed `exclude` in its chain) is omitted, in
// both the named-tail shape (the whole statement is excluded) and the
// bare-block shape (only that child is excluded). Other modifiers remain
// ignored.
func dhcpGroupInterfaceValues(prop *Node) []string {
	if dhcpNodeHasExclude(prop) {
		return nil
	}
	if len(prop.Keys) >= 2 {
		vals, excluded := dhcpPackedInterfaces(prop.Keys[1:], prop.Children)
		if excluded {
			return nil
		}
		return vals
	}
	var vals []string
	for _, child := range prop.Children {
		if dhcpNodeHasExclude(child) {
			continue
		}
		cv, excluded := dhcpPackedInterfaces(child.Keys, child.Children)
		if excluded {
			continue
		}
		vals = append(vals, cv...)
	}
	return vals
}

// dhcpInterfaceModifierArity is the number of argument tokens each
// per-interface modifier consumes in a packed Keys chain. It mirrors the
// `args` declared on the children of dhcpLocalServerGroupSchema's
// `interface` node; a modifier absent here is not a known keyword, so a
// token naming it is treated as an interface name (the valueList contract).
var dhcpInterfaceModifierArity = map[string]int{
	"access-profile": 1, "client-discover-match": 1, "dynamic-profile": 1,
	"exclude": 0, "overrides": 0, "service-profile": 1,
	"short-cycle-protection-lockout-max-time": 1,
	"short-cycle-protection-lockout-min-time": 1,
	"trace": 0, "upgrade-server": 1,
}

// dhcpPackedInterfaces parses one packed interface statement: a token
// sequence of interface names followed by a modifier chain. It returns
// the interface names before the first modifier keyword and whether an
// `exclude` modifier appears anywhere — as a modelled child, or in the
// packed chain at any position, with its own arguments skipped by arity
// so a following modifier is still recognised rather than mistaken for
// an interface name.
func dhcpPackedInterfaces(tokens []string, children []*Node) (vals []string, excluded bool) {
	for _, c := range children {
		if c.Name() == "exclude" {
			return nil, true
		}
	}
	inModifiers := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		arity, isModifier := dhcpInterfaceModifierArity[tok]
		if !isModifier {
			if inModifiers {
				// An unrecognised token inside a modifier chain is
				// chain garbage, not an interface name: never promote
				// it into Kea's interface list.
				continue
			}
			if tok != "" {
				vals = append(vals, tok)
			}
			continue
		}
		inModifiers = true
		if tok == "exclude" {
			return nil, true
		}
		i += arity // skip this modifier's arguments
	}
	return vals, false
}

// dhcpNodeHasExclude reports whether n carries an `exclude` modifier,
// either as a modelled child or anywhere in its packed Keys chain.
func dhcpNodeHasExclude(n *Node) bool {
	if n == nil {
		return false
	}
	_, excluded := dhcpPackedInterfaces(n.Keys, n.Children)
	return excluded
}

// dhcpLocalServerSchemaNode returns the live `system services
// dhcp-local-server` schema node so the compiler expands a packed tail with
// exactly the grammar the walker validates (#6821). It reads setSchema rather
// than restating the shape, so the two cannot drift.
func dhcpLocalServerSchemaNode() *schemaNode {
	return refDHCPServer.resolve()
}
