package lldp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/psaab/xpf/pkg/termsafe"
)

// NeighborSnapshot captures LLDP operational running state and a sorted
// snapshot of discovered neighbors under a single Manager read lock (#19959).
// Running is true iff at least one per-interface LLDP session is active.
type NeighborSnapshot struct {
	Running   bool
	Neighbors []*Neighbor
}

// Snapshot returns the live running state and a sorted snapshot of all
// discovered neighbors under one read lock (#19959).
func (m *Manager) Snapshot() NeighborSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return NeighborSnapshot{
		Running:   len(m.sessions) > 0,
		Neighbors: m.neighborsSnapshotLocked(),
	}
}

const (
	colWidthIface   = 12
	colWidthChassis = 20
	colWidthPort    = 16
	colWidthSysName = 20
)

// RenderNeighbors writes the `show lldp neighbors` table (or empty/stopped
// status line) for snap to w. It is the single renderer shared by both the
// local CLI and remote gRPC surfaces (#19959, #19960):
//
//   - When !snap.Running (LLDP disabled, unconfigured, or all interfaces
//     unresolved with zero active sessions), it writes "LLDP not running".
//   - When snap.Running and snap.Neighbors is empty, it writes
//     "No LLDP neighbors discovered".
//   - When populated, it escapes and bounds peer-controlled fields via
//     termsafe.QuoteFieldForDisplay (#10899) and qualifies only colliding
//     identities with their subtype and — where subtype alone is insufficient
//     — a stable bounded raw-identity discriminator (#19960).
func RenderNeighbors(w io.Writer, snap NeighborSnapshot, now time.Time) {
	if !snap.Running {
		fmt.Fprintln(w, "LLDP not running")
		return
	}
	if len(snap.Neighbors) == 0 {
		fmt.Fprintln(w, "No LLDP neighbors discovered")
		return
	}

	type displayRow struct {
		iface   string
		chassis string
		port    string
		sysName string
		ttl     int
		age     time.Duration
	}
	type collisionKey struct {
		iface   string
		chassis string
		port    string
	}

	rows := make([]displayRow, 0, len(snap.Neighbors))
	validNeighbors := make([]*Neighbor, 0, len(snap.Neighbors))
	groups := make(map[collisionKey][]int, len(snap.Neighbors))
	for _, n := range snap.Neighbors {
		if n == nil {
			continue
		}
		qIface := termsafe.QuoteFieldForDisplay(n.Interface, colWidthIface)
		qChassis := termsafe.QuoteFieldForDisplay(n.ChassisID, colWidthChassis)
		qPort := termsafe.QuoteFieldForDisplay(n.PortID, colWidthPort)
		qSys := termsafe.QuoteFieldForDisplay(n.SystemName, colWidthSysName)
		idx := len(rows)
		rows = append(rows, displayRow{
			iface:   qIface,
			chassis: qChassis,
			port:    qPort,
			sysName: qSys,
			ttl:     n.TTL,
			age:     now.Sub(n.LastSeen).Truncate(time.Second),
		})
		validNeighbors = append(validNeighbors, n)
		ck := collisionKey{iface: qIface, chassis: qChassis, port: qPort}
		groups[ck] = append(groups[ck], idx)
	}
	if len(rows) == 0 {
		fmt.Fprintln(w, "No LLDP neighbors discovered")
		return
	}

	chassisW := colWidthChassis
	portW := colWidthPort
	for _, idxs := range groups {
		if len(idxs) < 2 {
			continue
		}
		qualifyChassis, chassisNeedHash := identityQualificationNeed(validNeighbors, idxs, false)
		qualifyPort, portNeedHash := identityQualificationNeed(validNeighbors, idxs, true)
		for _, idx := range idxs {
			n := validNeighbors[idx]
			if qualifyChassis {
				qual := formatIdentityQualifier(chassisSubtypeLabel(n.ChassisSubtype), rawChassisBytes(n), chassisNeedHash[n.ChassisSubtype])
				rows[idx].chassis += " " + qual
				if len(rows[idx].chassis) > chassisW {
					chassisW = len(rows[idx].chassis)
				}
			}
			if qualifyPort {
				qual := formatIdentityQualifier(portSubtypeLabel(n.PortSubtype), rawPortBytes(n), portNeedHash[n.PortSubtype])
				rows[idx].port += " " + qual
				if len(rows[idx].port) > portW {
					portW = len(rows[idx].port)
				}
			}
		}
	}

	fmt.Fprintf(w, "%-*s %-*s %-*s %-*s %-6s %s\n",
		colWidthIface, "Interface",
		chassisW, "Chassis ID",
		portW, "Port ID",
		colWidthSysName, "System Name",
		"TTL", "Age")
	for _, r := range rows {
		fmt.Fprintf(w, "%-*s %-*s %-*s %-*s %-6d %s\n",
			colWidthIface, r.iface,
			chassisW, r.chassis,
			portW, r.port,
			colWidthSysName, r.sysName,
			r.ttl, r.age)
	}
}

// identityQualificationNeed inspects one colliding group of neighbors along
// either the chassis (isPort=false) or port (isPort=true) identity axis.
//
// qualify is true iff the group has more than one distinct (subtype, raw)
// identity along that axis. needHash[subtype] is true iff more than one
// distinct raw byte sequence shares that subtype within the group, meaning
// subtype alone cannot differentiate those rows.
func identityQualificationNeed(neighbors []*Neighbor, idxs []int, isPort bool) (qualify bool, needHash map[int]bool) {
	type idPair struct {
		subtype int
		raw     string
	}
	distinctIdentities := make(map[idPair]struct{}, len(idxs))
	rawBySubtype := make(map[int]map[string]struct{}, len(idxs))
	for _, idx := range idxs {
		n := neighbors[idx]
		var st int
		var raw string
		if isPort {
			st = n.PortSubtype
			raw = string(rawPortBytes(n))
		} else {
			st = n.ChassisSubtype
			raw = string(rawChassisBytes(n))
		}
		distinctIdentities[idPair{subtype: st, raw: raw}] = struct{}{}
		if rawBySubtype[st] == nil {
			rawBySubtype[st] = make(map[string]struct{})
		}
		rawBySubtype[st][raw] = struct{}{}
	}
	if len(distinctIdentities) < 2 {
		return false, nil
	}
	needHash = make(map[int]bool, len(rawBySubtype))
	for st, raws := range rawBySubtype {
		if len(raws) > 1 {
			needHash[st] = true
		}
	}
	return true, needHash
}

func rawChassisBytes(n *Neighbor) []byte {
	if len(n.rawChassis) > 0 {
		return n.rawChassis
	}
	return []byte(n.ChassisID)
}

func rawPortBytes(n *Neighbor) []byte {
	if len(n.rawPort) > 0 {
		return n.rawPort
	}
	return []byte(n.PortID)
}

func formatIdentityQualifier(subtypeLabel string, raw []byte, includeHash bool) string {
	if !includeHash {
		return "[" + subtypeLabel + "]"
	}
	sum := sha256.Sum256(raw)
	tag := hex.EncodeToString(sum[:4])
	if subtypeLabel == "" {
		return "[#" + tag + "]"
	}
	return "[" + subtypeLabel + "#" + tag + "]"
}

func chassisSubtypeLabel(st int) string {
	switch st {
	case chassisSubtypeChassisComponent:
		return "chassis"
	case chassisSubtypeInterfaceAlias:
		return "ifalias"
	case chassisSubtypePortComponent:
		return "port"
	case chassisSubtypeMACAddr:
		return "mac"
	case chassisSubtypeNetworkAddr:
		return "net"
	case chassisSubtypeInterfaceName:
		return "ifname"
	case chassisSubtypeLocallyAssigned:
		return "local"
	case 0:
		return "st0"
	default:
		return "st" + strconv.Itoa(st)
	}
}

func portSubtypeLabel(st int) string {
	switch st {
	case portSubtypeInterfaceAlias:
		return "ifalias"
	case portSubtypePortComponent:
		return "port"
	case portSubtypeMACAddr:
		return "mac"
	case portSubtypeNetworkAddr:
		return "net"
	case portSubtypeInterfaceName:
		return "ifname"
	case portSubtypeAgentCircuitID:
		return "circuit"
	case portSubtypeLocallyAssigned:
		return "local"
	case 0:
		return "st0"
	default:
		return "st" + strconv.Itoa(st)
	}
}
