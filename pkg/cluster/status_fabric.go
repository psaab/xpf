package cluster

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// FabricMemberInfo holds live physical and monitored link status for one child
// interface of a fabric link in `show chassis cluster interfaces`.
type FabricMemberInfo struct {
	Name        string
	PhysicalUp  bool
	MonitoredUp bool
}

// FabricInterfaceInfo holds live per-fabric status for a configured fabric
// interface (e.g. "fab0" or "fab1") in `show chassis cluster interfaces` (#19343).
type FabricInterfaceInfo struct {
	Name        string             // logical fabric interface (e.g. "fab0", "fab1")
	PhysicalUp  bool               // physical carrier when Members is empty (or aggregate)
	MonitoredUp bool               // monitored/forwarding health when Members is empty (or aggregate)
	Members     []FabricMemberInfo // child member interfaces with per-member live status
}

// BuildFabricInterfaces probes configured fabric interfaces (fab0/fab1) and
// their child members to build live per-fabric status for FormatInterfaces
// (#19343).
//
// PhysicalUp for each child member (or the fabric interface itself when no
// members are configured) is read from kernel link carrier/operstate via
// linkByName + LinkAttrsUp (defaulting to netlink.LinkByName when nil).
//
// MonitoredUp requires PhysicalUp and is resolved per fabric:
//   - In legacy fabric sync-transport mode (SyncTransport != "control-link")
//     with a non-nil Manager, disconnected session sync forces MonitoredUp=false
//     even when a dataplane snapshot is supplied.
//   - When monitoredByName is non-nil (an active userspace dataplane backend),
//     it is authoritative: MonitoredUp = PhysicalUp && monitoredByName[fabName],
//     so helper errors, stale status, or omitted fabric rows fail honest as
//     Monitored=Down rather than falling back to Up.
//   - Otherwise (non-userspace backend with nil monitoredByName), MonitoredUp
//     matches PhysicalUp (link-state monitored in control-link mode, or
//     carrier+sync in legacy fabric mode; never coupled to control-link
//     session-sync TCP state).
func BuildFabricInterfaces(
	cfg *config.Config,
	m *Manager,
	linkByName func(string) (netlink.Link, error),
	monitoredByName map[string]bool,
) []FabricInterfaceInfo {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	if linkByName == nil {
		linkByName = netlink.LinkByName
	}
	probeLinkUp := func(ref string) bool {
		linuxName := cfg.ResolveKernelIfName(ref)
		if linuxName == "" {
			return false
		}
		link, err := linkByName(linuxName)
		return err == nil && link != nil && link.Attrs() != nil && LinkAttrsUp(link.Attrs())
	}

	isControlLink := m != nil && m.SyncTransport() == "control-link"
	syncConnected := m != nil && m.IsSyncConnected()

	cc := cfg.Chassis.Cluster
	candidates := [2]string{cc.FabricInterface, cc.Fabric1Interface}
	seen := make(map[string]struct{}, 2)
	var out []FabricInterfaceInfo
	for _, fabName := range candidates {
		if fabName == "" {
			continue
		}
		if _, dup := seen[fabName]; dup {
			continue
		}
		seen[fabName] = struct{}{}

		var memberNames []string
		if fabIfc, ok := config.LookupInterface(cfg, fabName); ok && fabIfc != nil {
			memberNames = fabIfc.FabricMembers
		}

		resolveMonitored := func(physUp bool) bool {
			if !physUp {
				return false
			}
			if m != nil && !isControlLink && !syncConnected {
				return false
			}
			if monitoredByName != nil {
				return monitoredByName[fabName]
			}
			return true
		}

		if len(memberNames) > 0 {
			members := make([]FabricMemberInfo, 0, len(memberNames))
			anyPhysUp := false
			anyMonUp := false
			for _, member := range memberNames {
				physUp := probeLinkUp(member)
				monUp := resolveMonitored(physUp)
				members = append(members, FabricMemberInfo{
					Name:        member,
					PhysicalUp:  physUp,
					MonitoredUp: monUp,
				})
				if physUp {
					anyPhysUp = true
				}
				if physUp && monUp {
					anyMonUp = true
				}
			}
			out = append(out, FabricInterfaceInfo{
				Name:        fabName,
				PhysicalUp:  anyPhysUp,
				MonitoredUp: anyMonUp,
				Members:     members,
			})
		} else {
			physUp := probeLinkUp(fabName)
			monUp := resolveMonitored(physUp)
			out = append(out, FabricInterfaceInfo{
				Name:        fabName,
				PhysicalUp:  physUp,
				MonitoredUp: monUp,
			})
		}
	}
	return out
}

func upDownStatus(up bool) string {
	if up {
		return "Up"
	}
	return "Down"
}

// resolveFabricInterfaces returns the per-fabric entries to render in
// FormatInterfaces. When callers supply live probed input.Fabrics, those are
// used verbatim; otherwise legacy FabricInterface/Fabric1Interface fields
// degrade fail-honestly to PhysicalUp=false, MonitoredUp=false so unprobed
// fabrics are never stamped Up from control-link session-sync TCP state.
func resolveFabricInterfaces(input InterfacesInput) []FabricInterfaceInfo {
	if len(input.Fabrics) > 0 {
		out := make([]FabricInterfaceInfo, 0, len(input.Fabrics))
		for _, fab := range input.Fabrics {
			if fab.Name == "" {
				continue
			}
			out = append(out, fab)
		}
		if len(out) > 0 {
			return out
		}
	}
	var out []FabricInterfaceInfo
	seen := make(map[string]struct{}, 2)
	appendLegacy := func(name string, memberNames []string) {
		if name == "" {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		fab := FabricInterfaceInfo{Name: name}
		if len(memberNames) > 0 {
			fab.Members = make([]FabricMemberInfo, 0, len(memberNames))
			for _, member := range memberNames {
				fab.Members = append(fab.Members, FabricMemberInfo{Name: member})
			}
		}
		out = append(out, fab)
	}
	appendLegacy(input.FabricInterface, input.FabricMembers)
	appendLegacy(input.Fabric1Interface, input.Fabric1Members)
	return out
}

func fabricInterfaceOperationalUp(fab FabricInterfaceInfo) bool {
	if len(fab.Members) > 0 {
		for _, member := range fab.Members {
			if member.PhysicalUp && member.MonitoredUp {
				return true
			}
		}
		return false
	}
	return fab.PhysicalUp && fab.MonitoredUp
}

func anyFabricLinkUp(fabrics []FabricInterfaceInfo) bool {
	for _, fab := range fabrics {
		if fabricInterfaceOperationalUp(fab) {
			return true
		}
	}
	return false
}

// formatFabricSection writes the sync-link status header, fabric-link status
// header, and per-fabric/per-member table for FormatInterfaces (#19343).
func (m *Manager) formatFabricSection(b *strings.Builder, input InterfacesInput) {
	syncUp := m.IsSyncConnected()
	fabrics := resolveFabricInterfaces(input)

	if m.SyncTransport() == "control-link" {
		fmt.Fprintf(b, "Sync link status (control-link): %s\n", upDownStatus(syncUp))
		fmt.Fprintln(b)
		if len(fabrics) > 0 {
			fmt.Fprintf(b, "Fabric link status: %s\n", upDownStatus(anyFabricLinkUp(fabrics)))
			fmt.Fprintln(b)
		}
	} else {
		fabricLinkUp := syncUp
		if len(fabrics) > 0 {
			fabricLinkUp = anyFabricLinkUp(fabrics)
		}
		fmt.Fprintf(b, "Fabric link status: %s\n", upDownStatus(fabricLinkUp))
		fmt.Fprintln(b)
	}

	if len(fabrics) == 0 {
		return
	}
	fmt.Fprintln(b, "Fabric interfaces:")
	fmt.Fprintf(b, "    %-8s%-19s%-26s%s\n", "Name", "Child-interface", "Status", "Security")
	fmt.Fprintf(b, "    %-8s%-19s%s\n", "", "", "(Physical/Monitored)")
	for _, fab := range fabrics {
		if len(fab.Members) > 0 {
			for i, member := range fab.Members {
				name := ""
				if i == 0 {
					name = fab.Name
				}
				statusStr := fmt.Sprintf("%s  /  %s", upDownStatus(member.PhysicalUp), upDownStatus(member.PhysicalUp && member.MonitoredUp))
				fmt.Fprintf(b, "    %-8s%-19s%-26s%s\n", name, member.Name, statusStr, "Disabled")
			}
		} else {
			statusStr := fmt.Sprintf("%s  /  %s", upDownStatus(fab.PhysicalUp), upDownStatus(fab.PhysicalUp && fab.MonitoredUp))
			fmt.Fprintf(b, "    %-8s%-19s%-26s%s\n", fab.Name, fab.Name, statusStr, "Disabled")
		}
	}
	fmt.Fprintln(b)
}
