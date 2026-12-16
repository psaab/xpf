// Daemon-side glue invoked from CLI commit / rollback paths. The CLI
// owns these only when no daemon-supplied apply callback has been
// wired; in production xpfd wires applyConfigFn to its own reconcile
// loop and these helpers are skipped.
package cli

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/logging"
)

// syslogZoneNameMap builds the zone-id -> name reverse map for structured
// (RT_FLOW) syslog rendering. The zone-id namespace is the STABLE name-hash
// config.StableZoneID(name) (#3075) — the SAME namespace the compiler installs
// into the dataplane and the daemon publishes via applySyslogConfig /
// buildZoneIDs (daemon_ha_userspace.go). This is load-bearing because the event
// reader is SHARED with the daemon (daemon_run.go builds the embedded CLI with
// d.eventReader) and reloadSyslog runs on every LOCAL-CONSOLE commit/rollback
// AFTER the daemon reconcile already set the name-hash map: the previous
// sorted-positional (i+1) assignment CLOBBERED the shared map with wrong ids,
// regressing local-TTY commits to `zone-N` RT_FLOW rendering while
// gRPC/remote/API commits stayed correct (#3704 follow-up). StableZoneID is a
// pure function of the name, so this write is byte-identical to the daemon's
// regardless of reconcile ordering.
func syslogZoneNameMap(cfg *config.Config) map[uint32]string {
	names := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		names = append(names, name)
	}
	// #3719: under a StableZoneID collision two zone names fold to the same id,
	// and the dataplane installs only the sorted-first survivor. Reserved
	// dataplane/Junos context names are also excluded from installation, so
	// neither kind of excluded zone may claim an id in the syslog reverse map.
	// Otherwise RT_FLOW/syslog could render a real zone's traffic under the
	// wrong name.
	quarantined := config.ZoneQuarantineExclusionsForConfig(cfg)
	znMap := make(map[uint32]string, len(names))
	for _, name := range names {
		if _, drop := quarantined[name]; drop {
			continue
		}
		znMap[config.StableZoneID(name)] = name
	}
	return znMap
}

// reloadSyslog refreshes syslog state after a local commit/rollback.
// #15231 A47-05: when the daemon apply callbacks are wired, the daemon's
// applySyslogConfig already ran in-process for this commit (commitFn /
// applyConfigFn) and installed a deferred client set the daemon latch owns.
// Rebuilding here with the dialing constructor paid a dial per stream, tore
// down healthy connections, and installed a set the latch does not own — so
// on that path only the zone map is refreshed and the client set is left
// untouched. In standalone mode (no daemon callback) there is no other
// owner, so the CLI still builds the set itself via buildSyslogClients.
// Safe to call with a nil event reader.
func (c *CLI) reloadSyslog(cfg *config.Config) {
	if c.eventReader == nil {
		return
	}
	c.eventReader.SetZoneNames(syslogZoneNameMap(cfg))
	if c.commitFn != nil || c.commitConfirmedFn != nil || c.applyConfigFn != nil {
		// Daemon-owned (#15231 A47-05, #19508): applySyslogConfig already ran
		// under the daemon's apply serialization and owns both the event-mode
		// local writers and the deferred remote syslog clients. Do not rebuild
		// or wipe either set outside applySem from the CLI wrapper.
		return
	}

	if cfg.Security.Log.Mode == "event" {
		c.eventReader.ReplaceSyslogClients(nil) // close + clear any remote clients
		lw, err := logging.NewLocalLogWriter(logging.LocalLogConfig{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to create local log writer: %v\n", err)
		} else {
			if cfg.Security.Log.Format != "" {
				lw.Format = cfg.Security.Log.Format
			}
			c.eventReader.ReplaceLocalWriters([]*logging.LocalLogWriter{lw})
		}
		return
	}

	// Stream mode (standalone CLI): clear local writers and rebuild clients.
	c.eventReader.ReplaceLocalWriters(nil)
	c.eventReader.ReplaceSyslogClients(buildSyslogClients(cfg))
}

// buildSyslogClients constructs the syslog client set from the committed
// config's `security log stream` stanzas. It is the CLI-side, in-process
// commit/rollback counterpart of the daemon's applySyslogConfig
// (pkg/daemon/daemon_system.go) and MUST honor the configured transport the
// same way.
//
// #5712: this path runs on EVERY local-console commit/rollback (reloadSyslog,
// #3704) on the SHARED event reader, AFTER the daemon reconcile already
// installed the correct clients. It previously reconstructed every stream as
// plaintext UDP via NewSyslogClient — a duplicate runtime owner that
// CLOBBERED a configured TCP/TLS stream back down to UDP, silently downgrading
// the secure-syslog transport after an in-process commit. Building through
// NewSyslogClientTransport with the stream's configured protocol makes this
// rebuild PRESERVE the transport (idempotent with the daemon's build), so the
// single-owner posture holds regardless of which owner writes last. The
// per-stream source-address and facility are carried too, matching the daemon.
//
// A TCP/TLS receiver unreachable at commit returns a usable-but-unconnected
// client (#3351); it is installed in the reconnecting state rather than
// dropped, mirroring applySyslogConfig. Only a nil client (UDP construction
// failure, or an unsupported/typo'd transport rejected fail-closed by #5581)
// skips the stream.
func buildSyslogClients(cfg *config.Config) []*logging.SyslogClient {
	var clients []*logging.SyslogClient
	for name, stream := range cfg.Security.Log.Streams {
		// #6875 + #15078: MIRROR of daemon.applySyslogConfig. #5738 exists
		// because these two paths must bind the same source — an in-process
		// CLI commit and a daemon reconcile that disagree is the defect that
		// issue closed — so the per-stream source-interface arm belongs at
		// both sites or neither, and both interface arms resolve against
		// THIS stream's collector family (ResolveSyslogSourceAddrForCollector)
		// with no family-blind fallback after them.
		// TestSyslogSourcePrecedenceMatchesDaemon_6875 pins the agreement.
		//
		//	source-address  >  source-interface  >  global source-interface
		// #15270: stream source-address > stream source-interface > global
		// source-address > global source-interface (mirror daemon).
		srcAddr := stream.SourceAddress
		if srcAddr == "" && stream.SourceInterface != "" {
			srcAddr = config.ResolveSyslogSourceAddrForCollector(cfg, stream.SourceInterface, stream.Host)
		}
		if srcAddr == "" && cfg.Security.Log.SourceAddress != "" {
			srcAddr = cfg.Security.Log.SourceAddress
		}
		if srcAddr == "" && cfg.Security.Log.SourceInterface != "" {
			srcAddr = config.ResolveSyslogSourceAddrForCollector(cfg, cfg.Security.Log.SourceInterface, stream.Host)
		}
		protocol := stream.Transport.Protocol
		if protocol == "" {
			protocol = "udp"
		}
		// The final *tls.Config is nil — a TLS stream trusts the system CA
		// roots; a named transport tls-profile is rejected at commit
		// (validateSecurityLogStreamTLSProfileAST), matching applySyslogConfig.
		// #6829 round 8: classify the facility BEFORE constructing the client.
		// Construction DIALS, and an unmappable facility is the one diagnosis
		// that does not depend on the network being up — the same reasoning
		// already written at the host site. Measured before this change: a
		// stream with `host 192.0.2.10` (TEST-NET, UDP construction returns
		// nil,err) was skipped by the `client == nil` continue below and the
		// operator was never told the facility was ALSO unmappable.
		//
		// SPLIT, not moved, and this is the load-bearing part. The old position
		// supplied something besides ordering: `client` is guaranteed non-nil
		// there precisely BECAUSE the nil case already `continue`d. Hoisting the
		// whole block would put `client.Facility` on a pointer that does not
		// exist yet. So only the COMPUTE half moves — it needs nothing from
		// client — and the ASSIGN half stays below the continue, keeping the
		// same guarantee from the same source.
		//
		// haveFacility preserves the original conditional assignment: a stream
		// with no facility must keep the constructor default rather than be
		// overwritten with a zero value.
		var facility int
		var haveFacility bool
		if stream.Facility != "" {
			// #6829 A2: use the CHECKED form and report the substitution. The
			// schema enum gates this on the STRICT path only —
			// configstore.Store downgrades the gate to a warning on Load (boot)
			// and SyncApply (HA peer sync), so an unmappable name reaches here
			// on exactly the tolerant paths the severity belt is built for.
			// Untold, every record on this stream leaves under local0 while
			// `show system syslog` still reports the authored name.
			f, known := logging.ParseFacilityChecked(stream.Facility)
			// #6829 B2: NO wildcard suppression on this surface. `any` is the
			// Junos "all facilities" spelling on the system-syslog
			// host/file/user surface, whose facility key is an OPEN-ENDED
			// schema wildcard — and this is not that surface. A security
			// stream's facility is ValidateEnum(syslogFacilities) (#15703: the
			// BSD names plus the documented Junos names ParseFacilityChecked
			// maps) and does NOT include `any`; the stream carries a numeric
			// facility, so there is no wildcard for `any` to mean here.
			//
			// Suppressing on it therefore silenced the diagnostic on exactly
			// the population it was built for: `any` cannot arrive by strict
			// commit, so it arrives only via the TOLERANT paths
			// (configstore.Store's Load/SyncApply downgrade), and there it is
			// mapped to local0 with no warning at all — the silence this PR
			// exists to remove, reinstated by a helper borrowed from the other
			// surface.
			if !known {
				slog.Warn("security log: unmapped facility name; local0 selected — if this "+
					"stream's client is installed, its records will carry a facility the "+
					"configuration does not name (#5797)",
					"facility", stream.Facility, "using", "local0")
			}
			facility, haveFacility = f, true
		}
		client, err := logging.NewSyslogClientTransport(stream.Host, stream.Port, srcAddr, protocol, nil)
		if err != nil {
			if client == nil {
				fmt.Fprintf(os.Stderr, "warning: syslog stream %s (%s): %v\n", name, protocol, err)
				continue
			}
			// #3351: TCP/TLS receiver unreachable at apply — install reconnecting.
			fmt.Fprintf(os.Stderr, "warning: syslog stream %s (%s) receiver unreachable; installed in reconnecting state: %v\n", name, protocol, err)
		}
		if stream.Severity != "" {
			client.MinSeverity = logging.ParseSeverity(stream.Severity)
		}
		if haveFacility {
			// Assign half — see the classification block above the client
			// construction. This stays below the `client == nil` continue
			// because that continue is what makes the pointer safe here.
			client.Facility = facility
		}
		if stream.Category != "" {
			client.Categories = logging.ParseCategory(stream.Category)
		}
		// Per-stream format overrides global log format
		format := stream.Format
		if format == "" {
			format = cfg.Security.Log.Format
		}
		if format != "" {
			client.Format = format
		}
		clients = append(clients, client)
	}
	return clients
}

// buildFallbackInstanceConfig builds the per-instance FRR config for the
// callback-free CLI path, matching the daemon assembler's route and protocol
// fields.
func buildFallbackInstanceConfig(ri *config.RoutingInstanceConfig) frr.InstanceConfig {
	vrfName := "vrf-" + ri.Name
	tableID := 0
	forwarding := ri.InstanceType == "forwarding"
	if forwarding {
		// Forwarding instances have no VRF device; their statics render into
		// their dedicated kernel table.
		vrfName = ""
		tableID = ri.TableID
	}
	inst := frr.InstanceConfig{
		Name:              ri.Name,
		VRFName:           vrfName,
		TableID:           tableID,
		OSPF:              ri.OSPF,
		OSPFv3:            ri.OSPFv3,
		BGP:               ri.BGP,
		RIP:               ri.RIP,
		ISIS:              ri.ISIS,
		StaticRoutes:      ri.StaticRoutes,
		Inet6StaticRoutes: ri.Inet6StaticRoutes,
	}
	if forwarding {
		// An empty VRFName means "the GLOBAL instance" to generateProtocols,
		// so forwarding-instance protocols must not leak into the global scope.
		inst.OSPF, inst.OSPFv3, inst.BGP, inst.RIP, inst.ISIS = nil, nil, nil, nil, nil
	}
	return inst
}

// applyToDataplane drives the legacy CLI-side apply sequence: tunnel
// interfaces, eBPF compile, FRR config, then IPsec. Only used when the
// daemon does not wire applyConfigFn (e.g. CLI spawned standalone for
// testing). When applyConfigFn IS wired, the daemon's full reconcile
// runs instead and this function is skipped.
func (c *CLI) applyToDataplane(cfg *config.Config) error {
	// 1. Create tunnel interfaces first
	if c.routing != nil {
		var tunnels []*config.TunnelConfig
		for _, ifc := range cfg.Interfaces.Interfaces {
			if ifc == nil { // #5886: skip present-but-nil InterfaceConfig
				continue
			}
			if ifc.Tunnel != nil && ifc.Tunnel.Source != "" {
				tunnels = append(tunnels, ifc.Tunnel)
			}
			for _, unit := range ifc.Units {
				if unit == nil { // #5886: skip present-but-nil InterfaceUnit
					continue
				}
				if unit.Tunnel != nil {
					tunnels = append(tunnels, unit.Tunnel)
				}
			}
		}
		if err := c.routing.ApplyTunnels(tunnels); err != nil {
			fmt.Fprintf(os.Stderr, "warning: tunnel apply failed: %v\n", err)
		}
		if err := c.routing.ApplyXfrmi(cfg.Security.IPsec.VPNs); err != nil {
			fmt.Fprintf(os.Stderr, "warning: xfrmi apply failed: %v\n", err)
		}
	}

	// 2. Compile dataplane configuration
	if c.dp != nil && c.dp.IsLoaded() {
		if _, err := c.dp.Compile(cfg); err != nil {
			return err
		}
	}

	// 3. Apply all routes + dynamic protocols via FRR
	if c.frr != nil {
		// #9821/#9942: use the same declared-device constructor as the
		// daemon. It resolves secure-tunnel route refs through
		// Config.SecureTunnelUnitNetdev before the renderer's generic `.0`
		// collapse, while retaining both authored and Linux spellings.
		declaredNetdevs := frr.DeclaredNetdevsForConfig(cfg, nil)
		// Collect interface bandwidths and point-to-point flags for FRR.
		// #14138: same per-unit kernel naming as the daemon's
		// assembleFRRConfig — bandwidth on the interface's own kernel
		// device (RETH → local member), PointToPoint on the unit's own
		// device, never the untagged parent.
		ifaceBandwidths := make(map[string]uint64)
		ifaceP2P := make(map[string]bool)
		for name, ifc := range cfg.Interfaces.Interfaces {
			if ifc == nil { // #5886: skip present-but-nil InterfaceConfig
				continue
			}
			if ifc.Bandwidth > 0 {
				ifaceBandwidths[cfg.ResolveKernelIfName(name)] = ifc.Bandwidth
			}
			for unitNum, unit := range ifc.Units {
				if unit == nil { // #5886: skip present-but-nil InterfaceUnit
					continue
				}
				if unit.PointToPoint {
					ifaceP2P[cfg.ResolveKernelIfName(fmt.Sprintf("%s.%d", name, unitNum))] = true
				}
			}
		}

		fc := &frr.FullConfig{
			OSPF:                  cfg.Protocols.OSPF,
			OSPFv3:                cfg.Protocols.OSPFv3,
			BGP:                   cfg.Protocols.BGP,
			EVPN:                  cfg.Protocols.EVPN,
			RIP:                   cfg.Protocols.RIP,
			ISIS:                  cfg.Protocols.ISIS,
			StaticRoutes:          cfg.RoutingOptions.StaticRoutes,
			Inet6StaticRoutes:     cfg.RoutingOptions.Inet6StaticRoutes,
			PolicyOptions:         &cfg.PolicyOptions,
			InterfaceBandwidths:   ifaceBandwidths,
			DeclaredNetdevs:       declaredNetdevs,
			InterfacePointToPoint: ifaceP2P,
			// #9405: same canonical resolver the daemon's assembleFRRConfig
			// wires, so this legacy standalone-CLI apply path cannot render a
			// protocol interface operand the kernel has no device for.
			IfNameResolver: cfg.ResolveKernelIfName,
		}
		if c.dhcp != nil {
			for _, lease := range c.dhcp.Leases() {
				if !lease.Gateway.IsValid() {
					continue
				}
				fc.DHCPRoutes = append(fc.DHCPRoutes, frr.DHCPRoute{
					Gateway:   lease.Gateway.String(),
					Interface: lease.Interface,
					IsIPv6:    lease.Family == dhcp.AFInet6,
				})
			}
		}
		for _, ri := range cfg.RoutingInstances {
			fc.Instances = append(fc.Instances, buildFallbackInstanceConfig(ri))
		}
		if err := c.frr.ApplyFull(fc); err != nil {
			fmt.Fprintf(os.Stderr, "warning: FRR apply failed: %v\n", err)
		}
	}

	// 5. Apply IPsec config
	if c.ipsec != nil {
		if err := c.ipsec.Apply(ipsec.PrepareConfig(cfg)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: IPsec apply failed: %v\n", err)
		}
	}

	return nil
}
