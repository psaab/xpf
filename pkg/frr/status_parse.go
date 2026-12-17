// status_parse.go holds the parsed Get* methods and their public types.
//
// Every BUFFERED vtysh shell-out in this file goes through m.vtysh(ctx, ...) so
// tests can inject a fake executor and exercise the parsers without a
// real vtysh binary.
//
// #9755: StreamBGPRoutes calls the executor's VtyshStream directly, taking no
// VtyshLimiter slot or 15s vtyshTimeout. REST and gRPC callers each provide a
// dedicated concurrency limiter and a 10-minute elapsed budget. See
// Manager.vtysh for the buffered-read contract and the per-caller census test.
//
// Symbols (public types + methods):
//   - RIPRouteEntry, GetRIPRoutes
//   - ISISAdjacency, GetISISAdjacency
//   - OSPFNeighbor, GetOSPFNeighbors
//   - BGPPeerSummary, GetBGPSummary
//   - BGPRoute, GetBGPRoutes, StreamBGPRoutes, parseBGPRouteLine
//   - FRRRouteDetail, FRRNextHop, GetRouteDetailJSON
//   - FormatRouteDetail
//   - parseRouteJSON (package-private)
package frr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/routing"
)

// RIPRouteEntry represents a RIP route parsed from FRR's `show ip rip`.
// From carries the route's peer/source column; Interface is populated only when
// the FRR table supplies an observed interface column (#20859).
type RIPRouteEntry struct {
	Network   string
	NextHop   string
	Metric    string
	From      string
	Interface string
}

func isRIPRouteCode(tok string) bool {
	if len(tok) < 4 || tok[1] != '(' || tok[len(tok)-1] != ')' {
		return false
	}
	c := tok[0]
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func parseRIPHeaderColumns(fields []string) (fromIdx, ifaceIdx int) {
	fromIdx, ifaceIdx = -1, -1
	col := 0
	for i := 0; i < len(fields); i++ {
		name := strings.ToLower(fields[i])
		if name == "next" && i+1 < len(fields) && strings.EqualFold(fields[i+1], "hop") {
			name = "next hop"
			i++
		}
		switch name {
		case "from":
			fromIdx = col
		case "interface", "iface":
			ifaceIdx = col
		}
		col++
	}
	return fromIdx, ifaceIdx
}

// GetRIPRoutes queries FRR for RIP routes.
func (m *Manager) GetRIPRoutes(ctx context.Context) ([]RIPRouteEntry, error) {
	output, err := m.vtysh(ctx, "show ip rip")
	if err != nil {
		return nil, err
	}
	var routes []RIPRouteEntry
	fromIdx := 3
	ifaceIdx := -1
	inLegend := false
	pendingNet := ""
	lastNet := ""
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "%") {
			continue
		}
		if strings.HasPrefix(trimmed, "Codes:") || strings.HasPrefix(trimmed, "Sub-codes:") {
			inLegend = true
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Network" {
			fromIdx, ifaceIdx = parseRIPHeaderColumns(fields)
			inLegend = false
			pendingNet = ""
			continue
		}
		if inLegend || strings.HasPrefix(trimmed, "(") {
			continue
		}
		if isRIPRouteCode(fields[0]) {
			fields = fields[1:]
			if len(fields) == 1 {
				pendingNet = fields[0]
				continue
			}
			pendingNet = ""
			if len(fields) < 3 {
				continue
			}
		} else {
			indented := strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t")
			if indented && pendingNet != "" {
				fields = append([]string{pendingNet}, fields...)
				pendingNet = ""
			} else if indented && lastNet != "" && !strings.Contains(fields[0], "/") {
				fields = append([]string{lastNet}, fields...)
			} else {
				pendingNet = ""
			}
			if len(fields) < 3 {
				continue
			}
		}
		r := RIPRouteEntry{
			Network: fields[0],
			NextHop: fields[1],
			Metric:  fields[2],
		}
		if fromIdx >= 0 && len(fields) > fromIdx {
			r.From = fields[fromIdx]
		}
		if ifaceIdx >= 0 && len(fields) > ifaceIdx {
			r.Interface = fields[ifaceIdx]
		}
		lastNet = r.Network
		routes = append(routes, r)
	}
	return routes, nil
}

// ISISAdjacency represents an IS-IS adjacency.
//
// SystemID is PEER-CONTROLLED TEXT, not a numeric system ID (#6468). FRR
// substitutes the hostname the peer advertised in its Dynamic Hostname TLV
// (RFC 5301, `hostname dynamic` — on by default) for the dotted system ID
// whenever that mapping is known, so the first column of `show isis neighbor`
// is whatever the neighbour called itself. Every OTHER field inherits the same
// taint in the sense that it is peer-authored text and display sites must
// sanitize the WHOLE row — see termsafe.SanitizeRowForDisplay.
//
// The COLUMN SHIFT is fixed (#6590). GetISISAdjacency used to split the row
// left-to-right with strings.Fields, so a hostname containing a SPACE moved
// Interface/Level/State/HoldTime one column right and put peer bytes in each
// of them — and sanitizing could not repair that, because it keeps a row safe
// to print while preserving plausible printable text, so a shifted row could
// display a State the peer chose with no display guard able to detect it. The
// parse is now RIGHT-ANCHORED against a header-derived trailing width: only
// this first column can contain a space, so the trailing columns are taken
// from the end and the hostname absorbs the surplus. A row too short to carry
// every trailing column, or a table with no header to derive the width from,
// is dropped rather than guessed at.
//
// So SystemID remains peer-controlled text that must be sanitized before
// display, but Interface/Level/State/HoldTime are now FRR's values rather than
// whatever the peer's hostname spelled.
type ISISAdjacency struct {
	SystemID  string
	Interface string
	Level     string
	State     string
	HoldTime  string

	// Malformed marks a row the parser could not read: no header was seen
	// (so the trailing-column width is unknown), or the row is shorter than
	// that width. The derived fields are left EMPTY and Raw carries the line
	// (#7430).
	//
	// WHY REPORTED RATHER THAN DROPPED. `continue` made an unparseable row
	// simply not appear, which to an operator debugging a missing neighbour is
	// indistinguishable from "the adjacency does not exist" — it points at the
	// wrong problem. A row saying THIS LINE COULD NOT BE PARSED points at the
	// real one (an FRR version change, a truncated vtysh response).
	//
	// WHY NOT RENDERED PARTIALLY. The rejected alternative was to emit the row
	// with empty derived fields, which reports a neighbour in state "" —
	// quieter than column-forgery but still false. So the shape is "report as
	// unparseable", never "render partially", and a consumer MUST branch on
	// Malformed rather than read the empty fields.
	Malformed bool
	// Raw is the unparsed line, verbatim. It is PEER-INFLUENCED text — the
	// first column is the peer's advertised dynamic hostname — so every
	// display site must route it through termsafe, exactly as the parsed
	// cells are (#6468).
	Raw string
}

// frrVRFName maps a routing-instance name to the FRR VRF name
// ("vrf-"+name) via routing.VRFDeviceName, the single source of truth
// (#15265 B08-03, #16664). The argument to the Get*VRF queries is the
// bare Junos routing-instance name (as haRoutingRequirementsForRG
// stores it); FRR only knows the prefixed device name the daemon
// creates ("vrf-"+ri.Name). The prefix is applied unconditionally:
// an instance named "vrf-cust" queries "vrf-vrf-cust", never sibling
// instance "cust".
func frrVRFName(instance string) string {
	return routing.VRFDeviceName(instance)
}

// routingInstanceName maps an FRR VRF name back to the bare
// routing-instance name for display: "vrf-tenant" -> "tenant",
// "default"/"" -> "" (the global instance).
func routingInstanceName(vrfName string) string {
	if vrfName == "" || vrfName == "default" {
		return ""
	}
	return strings.TrimPrefix(vrfName, "vrf-")
}

// authoredInstanceName normalizes a caller-supplied bare routing-instance name
// without stripping a literal "vrf-" prefix (#16664, #20553): instances named
// "vrf-mgmt" or "vrf-a" keep their exact authored identity rather than
// collapsing into "mgmt" or "a".
func authoredInstanceName(vrf string) string {
	if vrf == "" || vrf == "default" {
		return ""
	}
	return vrf
}

func vrfShowCommand(vrf, base, suffix string) (string, error) {
	if vrf == "" {
		return base + " " + suffix, nil
	}
	vrf = frrVRFName(vrf)
	if !validFRRInterfaceOperand(vrf) {
		return "", fmt.Errorf("invalid routing instance %q for FRR status query", vrf)
	}
	return base + " vrf " + vrf + " " + suffix, nil
}

// GetISISAdjacency queries FRR for IS-IS adjacencies.
//
// strings.Fields splits on unicode.IsSpace ONLY, so ESC, DEL, BEL and the C1
// controls ride inside a token untouched — tokenizing is not sanitizing. The
// guard belongs at the display sites (see the ISISAdjacency doc); the values
// here stay raw for machine consumers.
func (m *Manager) GetISISAdjacency(ctx context.Context) ([]ISISAdjacency, error) {
	return m.GetISISAdjacencyVRF(ctx, "")
}

// GetISISAdjacencyVRF queries IS-IS adjacency state in one FRR routing instance.
func (m *Manager) GetISISAdjacencyVRF(ctx context.Context, vrf string) ([]ISISAdjacency, error) {
	command, err := vrfShowCommand(vrf, "show isis", "neighbor")
	if err != nil {
		return nil, err
	}
	output, err := m.vtysh(ctx, command)
	if err != nil {
		return nil, err
	}
	var adjs []ISISAdjacency
	// #6590: trailing-column count, learned from the header row. Only the
	// FIRST column can contain a space (it is the peer's advertised dynamic
	// hostname); every other column is FRR-generated and space-free. So the
	// row is parsed RIGHT-ANCHORED and the hostname absorbs the surplus,
	// instead of assigning tokens left-to-right and letting a space in the
	// hostname shift every later column one place right.
	//
	// Zero until the header is seen. A table with no header is not parsed:
	// without it the trailing width is unknown, and guessing is exactly the
	// failure this fixes.
	trailing := 0
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(line, "Area") {
			continue
		}
		// Header: "System Id  Interface  L  State  Holdtime  SNPA". Note
		// "System Id" is ONE column spelled with a space, so the trailing
		// width is the field count minus those two tokens — derived rather
		// than hardcoded, so an FRR release that adds or drops a trailing
		// column is followed rather than silently mis-parsed.
		if fields[0] == "System" && len(fields) >= 2 && fields[1] == "Id" {
			trailing = len(fields) - 2
			continue
		}
		if trailing <= 0 {
			// #7430: no header seen, so the trailing width is unknown and
			// guessing is the #6590 failure. Report the row rather than drop it.
			adjs = append(adjs, ISISAdjacency{Malformed: true, Raw: line})
			continue
		}
		// A row must carry every trailing column plus at least one token of
		// hostname. Anything shorter is malformed. #7430: report it rather than
		// skip it — a partial row would put peer-chosen text under the wrong
		// heading, which is the #6590 defect, but dropping it silently is the
		// display defect. Neither: mark it, carry the raw line, render neither
		// set of columns.
		if len(fields) < trailing+1 {
			adjs = append(adjs, ISISAdjacency{Malformed: true, Raw: line})
			continue
		}
		split := len(fields) - trailing
		adj := ISISAdjacency{
			SystemID: strings.Join(fields[:split], " "),
		}
		rest := fields[split:]
		if len(rest) >= 1 {
			adj.Interface = rest[0]
		}
		if len(rest) >= 2 {
			adj.Level = rest[1]
		}
		if len(rest) >= 3 {
			adj.State = rest[2]
		}
		if len(rest) >= 4 {
			adj.HoldTime = rest[3]
		}
		adjs = append(adjs, adj)
	}
	return adjs, nil
}

// OSPFNeighbor represents an OSPF neighbor.
type OSPFNeighbor struct {
	NeighborID string
	Priority   string
	State      string
	Address    string
	Interface  string
	Instance   string
}

// GetOSPFNeighbors queries FRR for OSPF neighbor state.
func (m *Manager) GetOSPFNeighbors(ctx context.Context) ([]OSPFNeighbor, error) {
	return m.GetOSPFNeighborsVRF(ctx, "")
}

// GetOSPFNeighborsVRF queries OSPF adjacency state in one FRR routing instance.
func (m *Manager) GetOSPFNeighborsVRF(ctx context.Context, vrf string) ([]OSPFNeighbor, error) {
	command, err := vrfShowCommand(vrf, "show ip ospf", "neighbor")
	if err != nil {
		return nil, err
	}
	output, err := m.vtysh(ctx, command)
	if err != nil {
		return nil, err
	}
	if warn := vtyshWarningLine(output); warn != "" {
		return nil, fmt.Errorf("%s: %s", command, warn)
	}

	inst := authoredInstanceName(vrf)
	var neighbors []OSPFNeighbor
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// Skip header lines
		if fields[0] == "Neighbor" || strings.HasPrefix(line, "-") {
			continue
		}
		n := OSPFNeighbor{
			NeighborID: fields[0],
			Priority:   fields[1],
			State:      fields[2],
			Instance:   inst,
		}
		if len(fields) >= 5 {
			n.Address = fields[len(fields)-2]
			n.Interface = fields[len(fields)-1]
		}
		neighbors = append(neighbors, n)
	}
	return neighbors, nil
}

// GetOSPFv3NeighborsVRF queries OSPFv3 adjacency state in one FRR routing instance.
func (m *Manager) GetOSPFv3NeighborsVRF(ctx context.Context, vrf string) ([]OSPFNeighbor, error) {
	command, err := vrfShowCommand(vrf, "show ipv6 ospf6", "neighbor")
	if err != nil {
		return nil, err
	}
	output, err := m.vtysh(ctx, command)
	if err != nil {
		return nil, err
	}
	var neighbors []OSPFNeighbor
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 || fields[0] == "Neighbor" || strings.HasPrefix(line, "-") {
			continue
		}
		neighbors = append(neighbors, OSPFNeighbor{
			NeighborID: fields[0],
			Priority:   fields[1],
			State:      fields[3],
			Interface:  fields[len(fields)-1],
		})
	}
	return neighbors, nil
}

// BGPPeerSummary represents a BGP peer in the summary.
type BGPPeerSummary struct {
	Neighbor string
	// AddressFamily is the AFI/SAFI the peer row belongs to
	// (e.g. "ipv4-unicast", "ipv6-unicast"). A neighbor activated in
	// more than one family produces one BGPPeerSummary per family, so
	// this field disambiguates the otherwise-duplicate neighbor rows.
	AddressFamily string
	// Instance is the bare routing-instance name the peer belongs to
	// ("tenant" for FRR VRF "vrf-tenant"); empty for the global/default
	// instance. Populated from the family's vrfName (or the enclosing
	// VRF key of `show bgp vrf all summary json`) so VRF-only peers are
	// attributable to their instance (#15265 B08-04).
	Instance string
	AS       string
	MsgRcvd  string
	MsgSent  string
	UpDown   string
	State    string
	// PfxRcd is the count of prefixes received from the peer. FRR only
	// tracks a non-zero value once the session reaches Established.
	PfxRcd string
}

// bgpSummaryFamilyJSON maps one AFI/SAFI object in the top level of
// "show bgp summary json" (FRR keys the top level by camelCase AFI/SAFI
// name — e.g. "ipv4Unicast", "ipv6Unicast" — each carrying a peers map).
type bgpSummaryFamilyJSON struct {
	RouterID string                 `json:"routerId"`
	AS       int64                  `json:"as"`
	VRFName  string                 `json:"vrfName"`
	Peers    map[string]bgpPeerJSON `json:"peers"`
}

// bgpPeerJSON maps one peer object under a family's "peers" map. FRR
// puts the real prefix-received count in "pfxRcd" (present, non-zero
// once Established) and the session state string in "state" — the text
// summary instead overloads a single "State/PfxRcd" column, which the
// old scraper misread (it stored the pfxRcd digit as the State and never
// populated PfxRcd). #3942.
// The declared field set is also a load-bearing security boundary (#6468).
// With `bgp default show-hostname` configured, FRR adds a "hostname" key to
// each peer object carrying the name the PEER advertised via the BGP hostname
// capability — attacker-controlled free text. encoding/json drops undeclared
// keys, so not declaring it is what keeps that text out of BGPPeerSummary and
// off the operator's terminal today. If a future change needs the hostname,
// the display sites in pkg/cli and pkg/grpcapi must already be sanitizing (they
// are, via termsafe.SanitizeRowForDisplay) — do not add the field on the
// assumption that this row is numeric.
type bgpPeerJSON struct {
	RemoteAs   int64  `json:"remoteAs"`
	MsgRcvd    int64  `json:"msgRcvd"`
	MsgSent    int64  `json:"msgSent"`
	PeerUptime string `json:"peerUptime"`
	State      string `json:"state"`
	PfxRcd     int64  `json:"pfxRcd"`
	PfxSnt     int64  `json:"pfxSnt"`
}

// GetBGPSummary queries FRR for the BGP peer summary across ALL VRFs
// via the structured JSON output ("show bgp vrf all summary json")
// and parses it. JSON is used instead of scraping the text table
// because the text table overloads a single "State/PfxRcd" column
// and appends footer lines ("Total number of neighbors N", blank/legend
// lines) that the old field-count scraper misparsed as phantom peers
// with an empty PfxRcd. #3942. Querying only the default VRF hid
// every tenant peer on a VRF-only box (#15265 B08-04); each returned
// peer carries its routing instance in BGPPeerSummary.Instance.
func (m *Manager) GetBGPSummary(ctx context.Context) ([]BGPPeerSummary, error) {
	output, err := m.vtysh(ctx, "show bgp vrf all summary json")
	if err != nil {
		return nil, err
	}
	return ParseBGPSummaryAllJSON(output)
}

// ParseBGPSummaryAllJSON parses `show bgp vrf all summary json`
// output. FRR may nest the per-VRF summaries under VRF-name keys
// ({"vrf-tenant": {"ipv4Unicast": {...}}}) or return the flat
// single-VRF shape; both are handled, stamping Instance from the
// enclosing VRF key / family vrfName.
func ParseBGPSummaryAllJSON(data string) ([]BGPPeerSummary, error) {
	return parseBGPSummaryJSON(data)
}

// GetBGPSummaryVRF queries BGP peer state in one FRR routing instance.
// vrf is the bare routing-instance name; it is normalized to the FRR
// VRF name ("vrf-"+name) by vrfShowCommand (#15265 B08-03). The empty
// (default/global) instance queries only the default VRF via
// "show bgp summary json" — NOT GetBGPSummary's "vrf all" — so a
// same-address peer Established in another instance cannot satisfy a
// default-instance requirement (#16829). Returned peers are filtered
// to the requested instance as defence in depth.
func (m *Manager) GetBGPSummaryVRF(ctx context.Context, vrf string) ([]BGPPeerSummary, error) {
	command, err := vrfShowCommand(vrf, "show bgp", "summary json")
	if err != nil {
		return nil, err
	}
	output, err := m.vtysh(ctx, command)
	if err != nil {
		return nil, err
	}
	peers, err := parseBGPSummaryJSON(output)
	if err != nil {
		return nil, err
	}
	if peers == nil {
		if vrf == "" {
			// Global/default path keeps the no-peers/no-error contract
			// (cf. GetBGPSummary): an empty summary is "no peers".
			return nil, nil
		}
		// `{}` / empty / non-JSON for a CONFIGURED instance means the
		// instance does not exist in FRR (or vtysh is wedged) — a status
		// error, not zero peers. Fail closed so HA readiness reports the
		// real reason instead of a misleading "no adjacency" (#15265).
		return nil, fmt.Errorf("BGP status unavailable for routing instance %q: empty or unparseable summary from %q", vrf, command)
	}
	filtered := make([]BGPPeerSummary, 0, len(peers))
	for _, peer := range peers {
		switch {
		case peer.Instance == vrf:
			// Stamped with the requested instance (for "" this is the
			// default instance, stamped from vrfName "default").
			filtered = append(filtered, peer)
		case vrf != "" && peer.Instance == "" && !hasStampedVRFPeer(peers):
			// Unstamped peers from a single-VRF reply whose family
			// omitted vrfName belong to the queried instance.
			peer.Instance = vrf
			filtered = append(filtered, peer)
		}
	}
	return filtered, nil
}

// hasStampedVRFPeer reports whether any peer carries a non-default
// instance stamp, i.e. the payload was a multi-instance ("vrf all")
// shape rather than a single-VRF reply that merely omitted vrfName.
func hasStampedVRFPeer(peers []BGPPeerSummary) bool {
	for _, peer := range peers {
		if peer.Instance != "" {
			return true
		}
	}
	return false
}

// parseBGPSummaryJSON parses FRR's "show bgp summary json" output into
// BGPPeerSummary entries, one per (address-family, neighbor). Output is
// deterministic: AFI/SAFI keys and neighbor addresses are both sorted.
// A nil slice (with nil error) signals "no usable summary at all"
// (empty, `{}`, or non-JSON) so the VRF-scoped caller can fail closed
// for a configured instance; the global show path treats it as no
// peers. A family object with an explicitly empty peers map yields a
// non-nil empty result (a valid peerless instance).
func parseBGPSummaryJSON(data string) ([]BGPPeerSummary, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return nil, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &raw); err != nil {
		// Not JSON at all — treat as "no peers" rather than surfacing a
		// parse error on the show path.
		return nil, nil
	}
	if len(raw) == 0 {
		return nil, nil
	}
	peers, sawFamily := parseBGPSummaryFamilies(raw, "")
	if !sawFamily {
		return nil, nil
	}
	if peers == nil {
		peers = []BGPPeerSummary{}
	}
	return peers, nil
}

// parseBGPSummaryFamilies parses one level of AFI/SAFI -> family
// objects. If a value is itself a map of AFI/SAFI objects (the
// `vrf all` nesting, keyed by VRF name), it recurses with that key as
// the enclosing VRF. sawFamily reports whether any family object (a
// value carrying a "peers" map, even empty) was seen.
func parseBGPSummaryFamilies(raw map[string]json.RawMessage, enclosingVRF string) (peers []BGPPeerSummary, sawFamily bool) {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		var fam bgpSummaryFamilyJSON
		if err := json.Unmarshal(raw[key], &fam); err == nil && fam.Peers != nil {
			sawFamily = true
			instance := routingInstanceName(fam.VRFName)
			if instance == "" && enclosingVRF != "" {
				instance = routingInstanceName(enclosingVRF)
			}
			// Sort neighbor addresses for deterministic output.
			addrs := make([]string, 0, len(fam.Peers))
			for a := range fam.Peers {
				addrs = append(addrs, a)
			}
			sort.Strings(addrs)
			af := bgpAFILabel(key)
			for _, addr := range addrs {
				pj := fam.Peers[addr]
				peers = append(peers, BGPPeerSummary{
					Neighbor:      addr,
					AddressFamily: af,
					Instance:      instance,
					AS:            strconv.FormatInt(pj.RemoteAs, 10),
					MsgRcvd:       strconv.FormatInt(pj.MsgRcvd, 10),
					MsgSent:       strconv.FormatInt(pj.MsgSent, 10),
					UpDown:        pj.PeerUptime,
					State:         pj.State,
					PfxRcd:        strconv.FormatInt(pj.PfxRcd, 10),
				})
			}
			continue
		}
		// Not a family object: maybe a VRF key nesting families
		// (`show bgp vrf all summary json`), or a non-family sibling
		// (e.g. {"warning": "..."}) which is skipped.
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(raw[key], &nested); err != nil || len(nested) == 0 {
			continue
		}
		sub, subSaw := parseBGPSummaryFamilies(nested, key)
		if subSaw {
			sawFamily = true
			peers = append(peers, sub...)
		}
	}
	return peers, sawFamily
}

// bgpAFILabel maps FRR's camelCase AFI/SAFI JSON key to a readable
// hyphenated label; unknown keys are returned verbatim.
func bgpAFILabel(key string) string {
	switch key {
	case "ipv4Unicast":
		return "ipv4-unicast"
	case "ipv6Unicast":
		return "ipv6-unicast"
	case "ipv4Multicast":
		return "ipv4-multicast"
	case "ipv6Multicast":
		return "ipv6-multicast"
	case "l2VpnEvpn":
		return "l2vpn-evpn"
	default:
		return key
	}
}

// BGPRoute represents a BGP route.
type BGPRoute struct {
	Network  string
	NextHop  string
	Metric   string
	LocPrf   string
	Weight   string
	Path     string
	Instance string
}

// MaxBGPRoutes is the shared production route-count ceiling for BGP diagnostics.
// REST keeps a package-local variable initialized from it for cap-path tests;
// gRPC uses the constant directly.
const MaxBGPRoutes = 100000

// maxBGPScanLine bounds a single `show bgp ipv4 unicast` line the streaming
// scanner will accept before erroring. FRR route lines are short (well under
// 1 KiB even with a long AS path); 1 MiB is a generous ceiling that still
// bounds the scanner's per-line buffer so a pathological/garbage line cannot
// grow it without limit.
const maxBGPScanLine = 1 << 20

type bgpTokenSpan struct {
	start int
	end   int
	text  string
}

func scanLineTokens(line string) []bgpTokenSpan {
	var out []bgpTokenSpan
	n := len(line)
	for i := 0; i < n; {
		for i < n && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' {
			i++
		}
		out = append(out, bgpTokenSpan{start: start, end: i, text: line[start:i]})
	}
	return out
}

// bgpTableParser parses `show bgp ipv4 unicast` lines incrementally using
// header-derived column boundaries when a table header is present (#20762),
// falling back to whitespace tokenization for headerless test fixtures.
type bgpTableParser struct {
	hasHeader bool
	metricEnd int
	locPrfEnd int
	weightEnd int
}

func (p *bgpTableParser) observeHeader(line string) bool {
	if !strings.Contains(line, "Network") || !strings.Contains(line, "Next Hop") || !strings.Contains(line, "Path") {
		return false
	}
	metricIdx := strings.Index(line, "Metric")
	locPrfIdx := strings.Index(line, "LocPrf")
	weightIdx := strings.Index(line, "Weight")
	pathIdx := strings.Index(line, "Path")
	if metricIdx < 0 || locPrfIdx < 0 || weightIdx < 0 || pathIdx < 0 {
		return false
	}
	if !(metricIdx < locPrfIdx && locPrfIdx < weightIdx && weightIdx < pathIdx) {
		return false
	}
	p.hasHeader = true
	p.metricEnd = metricIdx + len("Metric")
	p.locPrfEnd = locPrfIdx + len("LocPrf")
	p.weightEnd = weightIdx + len("Weight")
	return true
}

func (p *bgpTableParser) parseLine(line string) (BGPRoute, bool) {
	if p.observeHeader(line) {
		return BGPRoute{}, false
	}
	if !strings.HasPrefix(line, "*") && !strings.HasPrefix(line, " ") {
		return BGPRoute{}, false
	}
	tokens := scanLineTokens(line)
	if len(tokens) < 3 || tokens[0].text == "Network" {
		return BGPRoute{}, false
	}
	r := BGPRoute{
		Network: tokens[1].text,
		NextHop: tokens[2].text,
	}
	rest := tokens[3:]
	if len(rest) == 0 {
		return r, true
	}

	if p.hasHeader {
		// Standard FRR right-aligned numeric columns (Metric, LocPrf, Weight)
		// followed by left-aligned Path. Optional Metric or LocPrf columns may
		// be blank; column spans distinguish them accurately (#20762).
		if tokens[2].end <= p.metricEnd {
			var pathParts []string
			for _, tok := range rest {
				switch {
				case tok.end <= p.metricEnd:
					r.Metric = tok.text
				case tok.start >= p.metricEnd && tok.end <= p.locPrfEnd:
					r.LocPrf = tok.text
				case tok.start >= p.locPrfEnd && tok.end <= p.weightEnd:
					r.Weight = tok.text
				default:
					pathParts = append(pathParts, tok.text)
				}
			}
			r.Path = strings.Join(pathParts, " ")
			return r, true
		}
		// Next Hop overflowed its header column (e.g. long hostname/IPv6):
		// Metric, LocPrf, Weight precede Path when all 3 numeric columns exist.
		if len(rest) >= 4 {
			r.Metric = rest[0].text
			r.LocPrf = rest[1].text
			r.Weight = rest[2].text
			var pathParts []string
			for _, tok := range rest[3:] {
				pathParts = append(pathParts, tok.text)
			}
			r.Path = strings.Join(pathParts, " ")
			return r, true
		}
	}

	// Headerless fallback (legacy synthetic fixtures: "*> net nh metric path...").
	r.Metric = rest[0].text
	if len(rest) >= 2 {
		var pathParts []string
		for _, tok := range rest[1:] {
			pathParts = append(pathParts, tok.text)
		}
		r.Path = strings.Join(pathParts, " ")
	}
	return r, true
}

// parseBGPRouteLine parses one `show bgp ipv4 unicast` line into a BGPRoute.
// It reports ok=false for header/blank/short lines that carry no route. Shared
// by GetBGPRoutes (whole-string parse) and StreamBGPRoutes (incremental parse)
// so both interpret the table identically.
func parseBGPRouteLine(line string) (BGPRoute, bool) {
	var p bgpTableParser
	return p.parseLine(line)
}

// GetBGPRoutes queries FRR for default-VRF BGP routes and returns them as a
// slice. It buffers the entire table and remains for the local CLI; REST and
// gRPC use StreamBGPRoutes so large tables are not materialized in their
// handlers.
func (m *Manager) GetBGPRoutes(ctx context.Context) ([]BGPRoute, error) {
	return m.GetBGPRoutesVRF(ctx, "")
}

// GetBGPRoutesVRF queries FRR for IPv4 unicast BGP routes in one routing
// instance ("" = default VRF, non-empty = bare routing-instance name
// normalized to FRR's "vrf-<name>") and stamps Instance on each route (#20553).
func (m *Manager) GetBGPRoutesVRF(ctx context.Context, vrf string) ([]BGPRoute, error) {
	command, err := vrfShowCommand(vrf, "show bgp", "ipv4 unicast")
	if err != nil {
		return nil, err
	}
	output, err := m.vtysh(ctx, command)
	if err != nil {
		return nil, err
	}
	if warn := vtyshWarningLine(output); warn != "" {
		return nil, fmt.Errorf("%s: %s", command, warn)
	}

	inst := authoredInstanceName(vrf)
	var parser bgpTableParser
	var routes []BGPRoute
	for _, line := range strings.Split(output, "\n") {
		if r, ok := parser.parseLine(line); ok {
			r.Instance = inst
			routes = append(routes, r)
		}
	}
	return routes, nil
}

// StreamBGPRoutes queries FRR for default-VRF BGP routes and delivers them to
// fn one at a time (#5056). Delegates to StreamBGPRoutesVRF with vrf="".
func (m *Manager) StreamBGPRoutes(ctx context.Context, limit int, fn func(BGPRoute) error) (bool, error) {
	return m.StreamBGPRoutesVRF(ctx, "", limit, fn)
}

// StreamBGPRoutesVRF queries FRR for IPv4 unicast BGP routes in one routing
// instance ("" = default VRF, non-empty = bare routing-instance name
// normalized to FRR's "vrf-<name>") and delivers them to fn one at a time,
// scanning vtysh stdout incrementally so the full table is never buffered in
// memory (#5056, #20553). It stamps Instance via authoredInstanceName(vrf),
// stops after limit routes have been delivered (limit <= 0 means unbounded),
// reports truncated=true when stopped at the cap with more routes pending, and
// returns an error when zero routes were parsed and FRR emitted a '%'-prefixed
// warning line on exit 0.
//
// fn is invoked for each parsed route; if it returns an error (e.g. a
// downstream client write failed) the scan stops, the vtysh process is
// cancelled, and that error is returned. ctx cancellation (client disconnect)
// likewise kills vtysh so it does not keep dumping a table nobody will read.
func (m *Manager) StreamBGPRoutesVRF(ctx context.Context, vrf string, limit int, fn func(BGPRoute) error) (bool, error) {
	command, err := vrfShowCommand(vrf, "show bgp", "ipv4 unicast")
	if err != nil {
		return false, err
	}

	// A private cancel wraps the caller's ctx so an early stop (cap reached,
	// callback error) kills vtysh even when the caller's ctx is still live.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	rc, finish, err := m.executor().VtyshStream(ctx, command)
	if err != nil {
		return false, err
	}

	inst := authoredInstanceName(vrf)
	var parser bgpTableParser
	truncated := false
	var cbErr error
	count := 0
	firstWarn := ""
	scanner := bufio.NewScanner(rc)
	scanner.Buffer(make([]byte, 0, 64*1024), maxBGPScanLine)
	for scanner.Scan() {
		line := scanner.Text()
		if firstWarn == "" {
			if w := vtyshWarningLine(line); w != "" {
				firstWarn = w
			}
		}
		route, ok := parser.parseLine(line)
		if !ok {
			continue
		}
		if limit > 0 && count >= limit {
			truncated = true
			break
		}
		route.Instance = inst
		if err := fn(route); err != nil {
			cbErr = err
			break
		}
		count++
	}
	scanErr := scanner.Err()

	// Stop vtysh (it may still be producing after an early break) and reap it.
	cancel()
	_ = rc.Close()
	waitErr := finish()

	switch {
	case cbErr != nil:
		return truncated, cbErr
	case scanErr != nil:
		return truncated, scanErr
	case truncated:
		// We deliberately killed vtysh early; its resulting non-zero exit is
		// expected, not a real failure.
		return true, nil
	case waitErr != nil:
		return false, waitErr
	case count == 0 && firstWarn != "":
		return false, fmt.Errorf("%s: %s", command, firstWarn)
	default:
		return false, nil
	}
}

// FRRRouteDetail holds detailed route information parsed from FRR's JSON output.
type FRRRouteDetail struct {
	Prefix    string
	Protocol  string
	Selected  bool
	Installed bool
	Distance  int
	Metric    int
	Uptime    string
	Table     string
	// VRF is the FRR VRF name for a route from `show ip route vrf all`
	// ("default" for the main table); "" on the flat legacy shape (#15774).
	VRF      string
	NextHops []FRRNextHop
}

// FRRNextHop holds next-hop detail from FRR JSON.
type FRRNextHop struct {
	IP                string
	Interface         string
	DirectlyConnected bool
	Active            bool
	FIB               bool
	Recursive         bool
	// Type is the FRR nexthop type ("normal", "blackhole", "unreachable",
	// ...); "" when FRR omits it (#15774).
	Type string
}

// frrRouteJSON maps the JSON output of "show ip route json".
type frrRouteJSON struct {
	Prefix    string           `json:"prefix"`
	Protocol  string           `json:"protocol"`
	Selected  bool             `json:"selected"`
	Installed bool             `json:"installed"`
	Distance  int              `json:"distance"`
	Metric    int              `json:"metric"`
	Uptime    string           `json:"uptime"`
	Table     int              `json:"table"`
	VRF       string           `json:"vrf"`
	NextHops  []frrNextHopJSON `json:"nexthops"`
}

type frrNextHopJSON struct {
	IP                string `json:"ip"`
	InterfaceName     string `json:"interfaceName"`
	DirectlyConnected bool   `json:"directlyConnected"`
	Active            bool   `json:"active"`
	FIB               bool   `json:"fib"`
	Recursive         bool   `json:"recursive"`
	Type              string `json:"type"`
}

// GetRouteDetailJSON queries FRR for detailed IPv4 and IPv6 routes via vtysh JSON output.
//
// The `vrf all` form is used so routing-instance (VRF) routes are not
// omitted (#15774); FRR nests those payloads per VRF, while the flat
// legacy shape is still accepted by parseRouteJSON.
//
// Each family is queried independently. A per-command vtysh or JSON-parse
// failure is joined into the returned error (tagged with the failing
// command) instead of being swallowed, while the family that DID succeed
// is still returned. A non-nil error alongside a non-empty slice
// therefore means "partial result" — callers must render the partial and
// surface the error rather than dropping it (#5125).
func (m *Manager) GetRouteDetailJSON(ctx context.Context) ([]FRRRouteDetail, error) {
	var all []FRRRouteDetail
	var errs error
	for _, cmd := range []string{"show ip route vrf all json", "show ipv6 route vrf all json"} {
		output, err := m.vtysh(ctx, cmd)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("%q: %w", cmd, err))
			continue
		}
		routes, err := parseRouteJSON(output)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("%q: parse: %w", cmd, err))
			continue
		}
		all = append(all, routes...)
	}
	return all, errs
}

// parseRouteJSON parses FRR's JSON route output into FRRRouteDetail entries.
// It accepts both the flat shape ({"<prefix>": [...]}) and the
// `vrf all` shape ({"<vrf>": {"<prefix>": [...]}}), stamping VRF from
// the enclosing key or the entry's own vrf field (#15774).
func parseRouteJSON(data string) ([]FRRRouteDetail, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &top); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var result []FRRRouteDetail
	appendEntries := func(vrf string, entries []frrRouteJSON) {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Prefix < entries[j].Prefix })
		for _, e := range entries {
			routeVRF := vrf
			if routeVRF == "" {
				routeVRF = e.VRF
			}
			d := FRRRouteDetail{
				Prefix:    e.Prefix,
				Protocol:  e.Protocol,
				Selected:  e.Selected,
				Installed: e.Installed,
				Distance:  e.Distance,
				Metric:    e.Metric,
				Uptime:    e.Uptime,
				Table:     strconv.Itoa(e.Table),
				VRF:       routeVRF,
			}
			for _, nh := range e.NextHops {
				d.NextHops = append(d.NextHops, FRRNextHop{
					IP:                nh.IP,
					Interface:         nh.InterfaceName,
					DirectlyConnected: nh.DirectlyConnected,
					Active:            nh.Active,
					FIB:               nh.FIB,
					Recursive:         nh.Recursive,
					Type:              nh.Type,
				})
			}
			result = append(result, d)
		}
	}
	for _, key := range keys {
		var flat []frrRouteJSON
		if err := json.Unmarshal(top[key], &flat); err == nil {
			appendEntries("", flat)
			continue
		}
		var byPrefix map[string][]frrRouteJSON
		if err := json.Unmarshal(top[key], &byPrefix); err != nil {
			return nil, err
		}
		prefixes := make([]string, 0, len(byPrefix))
		for p := range byPrefix {
			prefixes = append(prefixes, p)
		}
		sort.Strings(prefixes)
		for _, p := range prefixes {
			appendEntries(key, byPrefix[p])
		}
	}
	return result, nil
}

// FormatRouteDetail formats FRR route details in Junos-style output.
func FormatRouteDetail(routes []FRRRouteDetail) string {
	var b strings.Builder
	for _, r := range routes {
		active := " "
		if r.Selected {
			active = "*"
		}
		fmt.Fprintf(&b, "%s %s\n", active, r.Prefix)
		if r.VRF != "" {
			fmt.Fprintf(&b, "    VRF: %s\n", r.VRF)
		}
		fmt.Fprintf(&b, "    Protocol: %s\n", r.Protocol)
		fmt.Fprintf(&b, "    Preference: %d/%d\n", r.Distance, r.Metric)
		if r.Uptime != "" {
			fmt.Fprintf(&b, "    Age: %s\n", r.Uptime)
		}
		if r.Installed {
			b.WriteString("    State: installed\n")
		}
		for _, nh := range r.NextHops {
			switch {
			case nh.Type == "blackhole":
				b.WriteString("    Next-hop: Discard\n")
			case nh.Type == "unreachable":
				b.WriteString("    Next-hop: Reject\n")
			case nh.DirectlyConnected:
				fmt.Fprintf(&b, "    Next-hop: directly connected via %s\n", nh.Interface)
			case nh.IP != "" && nh.Interface != "":
				fmt.Fprintf(&b, "    Next-hop: %s via %s\n", nh.IP, nh.Interface)
			case nh.IP != "":
				label := "Next-hop"
				if nh.Recursive {
					label = "    Resolved"
				}
				fmt.Fprintf(&b, "    %s: %s\n", label, nh.IP)
			case nh.Interface != "":
				fmt.Fprintf(&b, "    Next-hop: via %s\n", nh.Interface)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}
