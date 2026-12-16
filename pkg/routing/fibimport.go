package routing

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
)

// #7409 — the kernel-learned route importer.
//
// THE DEFECT. The userspace dataplane FIB is built by
// pkg/dataplane/userspace buildRouteSnapshots from four CONFIG-DERIVED
// sources only: config statics, connected prefixes, the ip-rule leak
// mirror, and the ip-monitoring overlay. Nothing reads the kernel FIB. But
// FRR installs BGP/OSPF/IS-IS/RIP routes, and DHCP-learned defaults plus
// RFC 3442 classless routes on NON-management interfaces, straight into the
// kernel's main table where the helper never sees them. The result is a
// divergence with two distinct failure modes, both reachable by a sender
// who picks the destination:
//
//   - No less-specific route covers the destination in the helper FIB
//     (typically: no config default) -> the lookup resolves NoRoute, the
//     frame is slow-path eligible (userspace-dp is_slow_path_eligible), and
//     it is REINJECTED to xpf-usp0. #7480 now adjudicates that reinject
//     against the computable zone pair, so a frame the operator's policy
//     denies is refused instead of delegated; what follows describes the
//     pre-#7480 behaviour and still describes a POLICY-PERMITTED frame,
//     which is delegated by design. The kernel then forwards it via the
//     learned route with no zone policy, no session, no NAT and no screen —
//     and nothing downstream catches it (there is no nftables `hook
//     forward` chain at all, ip_forward is force-enabled while armed, and
//     rp_filter is deliberately 0 on the TUN). That is the #7409 policy
//     bypass.
//   - A config default DOES cover it -> the helper forwards to the STATIC
//     default's next-hop instead of the learned one. Policy is evaluated,
//     so this is not a bypass, but the traffic silently takes the wrong
//     path. This second mode is the more common production symptom and the
//     one the shipped HA configs actually sit in.
//
// THE FIX. Import the kernel's learned routes so the helper FIB agrees with
// the FIB the reinject would have consulted. The importer is deliberately
// NARROW: it imports exact kernel-selected unicast paths and the kernel's own
// explicit blackhole prefixes, but never broadens a discard to a less-specific
// match or adopts the HA inactive-RG sentinel owned by the helper.
//
// WHAT THIS DOES NOT DO. It does not close the hole, it BOUNDS it — and
// #7437 has since narrowed that bound rather than removing it.
//
// Before #7437 the snapshot was pushed on operator commit and on
// ip-monitoring actuation only, with no kernel route-event subscription
// anywhere in the repo, so the window was "time to the next commit" —
// unbounded in practice on a quiet box with a flapping peer. #7437 adds
// the rtnetlink route listener (pkg/daemon/daemon_route_listener.go,
// modelled on the RTM_NEWNEIGH listener as this comment used to
// recommend), so a kernel route change now drives a republish on its own.
//
// THE WINDOW IS NARROWER, NOT GONE, and the distinction is load-bearing.
// The listener MARKS; the republish is coalesced (pkg/coalesce, debounce
// 1 s / throttle 3 s) because a per-event full snapshot replace under BGP
// churn would starve session installs on the shared control socket. So a
// route learned at t still reaches the helper FIB some seconds later, and
// on a fresh boot the first push still bounds it.
//
// Because a window survives, the NoRoute disposition MUST STILL stay
// slow-path eligible: dropping it instead — which #6664 proposes — would
// black-hole every learned destination for the width of that window, and
// on a fresh boot for the width of the first push. #7437 shrinks the
// exposure; it does not make #6664 safe by itself.

// LearnedRouteImportPreference is the fallback preference assigned to imported
// kernel-selected routes when no same-prefix dynamic protocol distance applies.
//
// The snapshot builder compares BGP, OSPF, IS-IS and RIP routes with
// their Junos-scale preferences (#16620): OSPF 10, IS-IS conservatively
// 15 (the kernel protocol metadata does not expose its level), RIP 100,
// and BGP 170. This is distinct from zebra's IS-IS distance 115; #17735
// fails closed where FRR cannot preserve the Junos ordering. Other
// learned routes keep this preference: configured routes at this preference
// or better remain sole, while a worse configured fallback stays beside the
// imported route. This value also mirrors FRR's DHCP default distance.
const LearnedRouteImportPreference = 200

// haInactiveBlackholePriority is the sentinel priority used for kernel
// blackholes that enforce userspace HA ownership locally. Those routes must
// remain owned by the helper's HA disposition, not be imported a second time.
const haInactiveBlackholePriority = 4242

// clusterNull0KernelPriority is the kernel RTA_PRIORITY of the
// cluster-mode Null0 defaults (#15742). renderClusterModeDefaults
// renders them at FRR admin distance 250 with tag 2500; FRR installs
// them at kernel metric 20. Because FRR installs EVERY staticd route
// (including operator `0.0.0.0/0 discard|reject`, `generate route`, and
// covering-discard-resolved default statics) with RTPROT_ZSTATIC (196)
// and metric 20 while keeping tag 2500 only in zebra's RIB, this kernel
// shape is a necessary CANDIDATE filter only — #19081 confirms provenance
// through ClusterNull0Verifier (wired to cluster mode + zebra RIB tag
// 2500) before stamping ClusterTerminal. The protocol half accepts both
// static spellings: RTPROT_STATIC (4) and FRR's RTPROT_ZSTATIC (196).
const clusterNull0KernelPriority = 20

// ClusterNull0Verifier reports whether the main-table (table 254) kernel
// default negative route for family (netlink.FAMILY_V4 or netlink.FAMILY_V6)
// is backed by FRR's internal tag-2500 cluster Null0 default rather than an
// operator static discard/reject or covering-discard-resolved default (#19081).
//
// Returning false or a non-nil error fails CLOSED to ClusterTerminal=false so
// an operator discard/reject is never mis-tagged as a fabric-redirect terminal.
type ClusterNull0Verifier func(family int) (bool, error)

var (
	clusterNull0VerifierMu sync.RWMutex
	clusterNull0Verifier   ClusterNull0Verifier
	clusterNull0VerifierID uint64
)

// RegisterClusterNull0Verifier installs fn as the active provenance verifier
// used by ImportLearnedRoutes and returns an idempotent unregister closure
// that clears the verifier only if this registration is still active, so
// overlapping Daemon lifetimes cannot clobber each other (#19081).
func RegisterClusterNull0Verifier(fn ClusterNull0Verifier) func() {
	clusterNull0VerifierMu.Lock()
	clusterNull0VerifierID++
	id := clusterNull0VerifierID
	clusterNull0Verifier = fn
	clusterNull0VerifierMu.Unlock()
	return func() {
		clusterNull0VerifierMu.Lock()
		if clusterNull0VerifierID == id {
			clusterNull0Verifier = nil
		}
		clusterNull0VerifierMu.Unlock()
	}
}

// SetClusterNull0VerifierForTest installs a test provenance verifier and
// returns a restore closure for t.Cleanup (#19081).
func SetClusterNull0VerifierForTest(fn ClusterNull0Verifier) func() {
	clusterNull0VerifierMu.Lock()
	prev := clusterNull0Verifier
	clusterNull0VerifierID++
	clusterNull0Verifier = fn
	clusterNull0VerifierMu.Unlock()
	return func() {
		clusterNull0VerifierMu.Lock()
		clusterNull0VerifierID++
		clusterNull0Verifier = prev
		clusterNull0VerifierMu.Unlock()
	}
}

func currentClusterNull0Verifier() ClusterNull0Verifier {
	clusterNull0VerifierMu.RLock()
	fn := clusterNull0Verifier
	clusterNull0VerifierMu.RUnlock()
	return fn
}

var (
	clusterNull0VerifyErrMu   sync.Mutex
	clusterNull0VerifyErrLast = map[int]string{}
)

func logClusterNull0VerifyResult(family int, err error) {
	clusterNull0VerifyErrMu.Lock()
	defer clusterNull0VerifyErrMu.Unlock()
	if err == nil {
		if prev, had := clusterNull0VerifyErrLast[family]; had && prev != "" {
			delete(clusterNull0VerifyErrLast, family)
			slog.Info("learned-route import: cluster Null0 RIB provenance verification recovered (#19081)",
				"family", familyName(family))
		}
		return
	}
	msg := err.Error()
	if clusterNull0VerifyErrLast[family] == msg {
		return
	}
	clusterNull0VerifyErrLast[family] = msg
	slog.Warn("learned-route import: cluster Null0 RIB provenance verification failed; failing closed to ClusterTerminal=false (#19081)",
		"family", familyName(family), "err", err)
}

type clusterNull0Cache struct {
	verifier ClusterNull0Verifier
	memo     map[int]bool
}

func newClusterNull0Cache() *clusterNull0Cache {
	return &clusterNull0Cache{
		verifier: currentClusterNull0Verifier(),
		memo:     make(map[int]bool, 2),
	}
}

func (c *clusterNull0Cache) verify(family int) bool {
	if c == nil || c.verifier == nil {
		return false
	}
	if ok, seen := c.memo[family]; seen {
		return ok
	}
	ok, err := c.verifier(family)
	logClusterNull0VerifyResult(family, err)
	if err != nil {
		ok = false
	}
	c.memo[family] = ok
	return ok
}

func isClusterNull0Candidate(r netlink.Route, family, tableID int, dst string) bool {
	if tableID != mainTableID {
		return false
	}
	isDefault := (family == netlink.FAMILY_V4 && dst == "0.0.0.0/0") ||
		(family == netlink.FAMILY_V6 && dst == "::/0")
	return isDefault &&
		clusterStaticProtocol(r.Protocol) &&
		r.Priority == clusterNull0KernelPriority
}

// clusterStaticProtocol reports whether a kernel route protocol is a
// static spelling: RTPROT_STATIC for manual routes, RTPROT_ZSTATIC
// (196) for every FRR/staticd route. Both name the same provenance;
// accepting only the former missed the live cluster Null0 (#15742e).
func clusterStaticProtocol(p netlink.RouteProtocol) bool {
	return p == netlink.RouteProtocol(unix.RTPROT_STATIC) || int(p) == rtprotZStatic
}

// mgmtVRFTableID is the kernel routing table backing the management VRF
// (config.ManagementVRFTableID, #9622), named here to hard-exclude the table
// from the import.
//
// Management-interface (fxp*/fab*/em*) DHCP leases are NOT owned by FRR —
// pkg/daemon collectDHCPRoutes skips them and programs them directly via
// netlink into this table, stamped RTPROT_DHCP. A packet reinjected on
// xpf-usp0 resolves in main and can never reach table 999, so those routes
// are not part of the #7409 exposure. Importing them would be actively
// harmful: it would hand the transit fast path a route to the management
// gateway that the kernel path would never have used.
const mgmtVRFTableID = config.ManagementVRFTableID

// learnedRouteListFn is the netlink route enumerator, indirected so tests
// can drive the importer against synthetic kernel tables and assert a
// transient failure is surfaced rather than swallowed. Mirrors the
// ruleListFn seam in pkg/dataplane/userspace routes.go.
var learnedRouteListFn = netlink.RouteListFiltered

// SetLearnedRouteListFnForTest installs a fake netlink route enumerator for
// the duration of a test and returns a restore closure the caller defers via
// t.Cleanup. It lives in production-compiled code (not _test.go) so the
// cross-language FIB golden in pkg/dataplane/userspace can drive the REAL
// ImportLearnedRoutes against a synthetic kernel dump (#11419): the golden
// binds config → builder + learned import → snapshot JSON → Rust FIB, and a
// seam confined to this package would force the golden to stub the very
// importer it exists to cover. Never called from production code.
func SetLearnedRouteListFnForTest(fn func(int, *netlink.Route, uint64) ([]netlink.Route, error)) func() {
	prev := learnedRouteListFn
	learnedRouteListFn = fn
	return func() { learnedRouteListFn = prev }
}

// LearnedRoute is one kernel-FIB unicast or blackhole route that the userspace
// dataplane FIB does not derive from configuration.
// It is deliberately a flat value with no netlink types in it: the consumer
// (pkg/dataplane/userspace buildRouteSnapshots) turns it into a
// RouteSnapshot, and keeping netlink out of the boundary means the snapshot
// builder's tests do not need a kernel.
type LearnedRoute struct {
	// TableID is the kernel table the route was read from.
	TableID int
	// Family is netlink.FAMILY_V4 or netlink.FAMILY_V6 from the route dump.
	// Keep it on the value so consumers can distinguish otherwise identical
	// table/protocol groups from separate address-family dumps.
	Family int
	// Metric is the Linux route priority (RTA_PRIORITY). Lower metrics win
	// within one learned prefix; snapshots keep the fixed import preference.
	Metric int
	// Destination is the route prefix in CIDR form. A kernel default route
	// carries a nil Dst; it is normalised here to "0.0.0.0/0" or "::/0" so
	// the consumer never has to special-case it. Getting this wrong would
	// drop exactly the DHCP-learned default that motivates the import.
	Destination string
	// Discard is true for an imported RTN_BLACKHOLE route. It carries no
	// next-hops; the helper must drop traffic matching this prefix.
	Discard bool
	// Reject is true for an imported RTN_UNREACHABLE route (FRR `reject`).
	// It carries no next-hops; the helper must drop traffic matching this
	// prefix and return an ICMP unreachable, exactly like a config `reject`
	// static. Before #15742 only RTN_BLACKHOLE was adopted, so the
	// cluster-mode Null0 defaults — which FRR installs in the kernel as
	// RTN_UNREACHABLE at metric 20 (`unreachable (blackhole)` in zebra,
	// `blackhole default proto static metric 20` in `ip route`) — never
	// reached the helper FIB at all: a split-RG node whose real default
	// was HA-filtered away had NO default in the helper and resolved
	// NoRoute instead of the intended terminal route.
	Reject bool
	// ClusterTerminal is true only for the cluster-mode Null0 defaults
	// (#15742 round-4, #19081): a main-table (254) negative learned row
	// whose (destination, protocol, kernel metric) matches the cluster
	// Null0 shape AND whose provenance is positively confirmed against
	// FRR's RIB tag 2500 (ClusterNull0Verifier). Operator static
	// discard/reject defaults, covering-discard-resolved default statics,
	// non-main-table defaults, and standalone blackhole defaults stay
	// ClusterTerminal=false so they remain local drops.
	ClusterTerminal bool
	// NextHops holds every gateway leg of a unicast route, in kernel order.
	// A discard route has no next-hops.
	NextHops []string
	// NextHopWeights parallels NextHops in kernel leg order (#11402). Each
	// entry is the Linux multipath weight for that leg, uint32(Hops)+1 in
	// the 1..256 range; a single-path route carries exactly one weight of
	// 1. The consumer must never sort or reorder the legs: the weight at
	// index i selects the next hop at index i.
	NextHopWeights []uint32
	// Protocol is the rtnetlink protocol name (rtProtoName) that admitted the
	// route. The helper uses "bgp", "ospf", "isis", and "rip" for same-prefix
	// distance arbitration; other names remain available for diagnostics.
	Protocol string
	// MTU is the kernel route-wide RTA_METRICS/RTAX_MTU constraint.
	// Zero means absent or unknown.
	MTU int
}

// learnedRouteProtocols is the set of rtnetlink protocol values whose routes
// the importer will adopt.
//
// FRR's zebra stamps each FIB route with the originating daemon's RTPROT_*
// value via zebra2proto(); rtProtoName in routes.go is the SSOT for that
// mapping and this set is keyed on the same constants. RTPROT_ZSTATIC (196,
// FRR staticd) is the value that carries DHCP-learned defaults, RFC 3442
// classless routes, generate-routes and backup-router — i.e. the whole
// no-dynamic-protocol-needed half of the #7409 exposure.
//
// RTPROT_REDIRECT (1) is deliberately ABSENT: an ICMP-redirect-installed
// route is not a routing decision this firewall should adopt into its fast
// path.
var learnedRouteProtocols = map[int]bool{
	unix.RTPROT_KERNEL: true, // 2   — connected/local/kernel (also FRR)
	unix.RTPROT_BOOT:   true, // 3   — boot-time / legacy dhcp
	unix.RTPROT_STATIC: true, // 4   — manual `ip route`
	unix.RTPROT_DHCP:   true, // 16
	unix.RTPROT_BGP:    true, // 186
	unix.RTPROT_ISIS:   true, // 187
	unix.RTPROT_OSPF:   true, // 188
	unix.RTPROT_RIP:    true, // 189
	rtprotZStatic:      true, // 196 — FRR staticd
	RTProtoEphemeral:   true, // 0x59 — TTL-leased ephemeral RIB (#19593)
}

// ImportLearnedRoutes reads the given kernel routing tables and returns the
// unicast routes that are candidates for the userspace dataplane FIB.
//
// tableIDs is the caller's bounded table set — main plus each configured
// routing instance's table. The dump is scoped per table rather than
// enumerating every table on the box so an unrelated table (a foreign
// daemon's, or the local/broadcast tables) can never leak into the fast
// path.
//
// FAIL CLOSED. A netlink failure for ANY (table, family) pair aborts the
// whole import with an error and no partial result. This mirrors the #3772
// M9 contract the ip-rule enumeration already follows in
// pkg/dataplane/userspace routes.go: a PARTIAL learned-route set is worse
// than none, because the snapshot builder cannot tell "this prefix has no
// learned route" from "this family's dump failed", and would publish a FIB
// that silently omits a subset of destinations while the kernel keeps
// routing them. Note this differs from the DISPLAY path's #5125
// partial-result contract in routes.go: `show route` renders what it can
// because a missing row misleads a human, whereas a missing FIB entry
// misdirects a packet.
func ImportLearnedRoutes(tableIDs []int) ([]LearnedRoute, error) {
	var out []LearnedRoute
	names := newLinkNameCache()
	clusterNull0 := newClusterNull0Cache()
	for _, tableID := range tableIDs {
		if tableID <= 0 || tableID == mgmtVRFTableID {
			continue
		}
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			filter := &netlink.Route{Table: tableID}
			routes, err := learnedRouteListFn(family, filter, netlink.RT_FILTER_TABLE)
			if err != nil {
				return nil, fmt.Errorf(
					"learned-route import: %s route dump failed (table %d): %w",
					familyName(family), tableID, err)
			}
			for _, r := range routes {
				lr, ok := importableRouteScoped(r, family, tableID, names.lookup, clusterNull0)
				if !ok {
					continue
				}
				out = append(out, lr)
			}
		}
	}
	return out, nil
}

// importableRoute decides whether one kernel route is adoptable and, if so,
// converts it.
//
// Every rejection below is a deliberate safety property, not a
// simplification:
//
//   - Only RTN_UNICAST, RTN_BLACKHOLE and RTN_UNREACHABLE are adopted.
//     A blackhole/unreachable is an explicit negative route needed to
//     preserve kernel longest-prefix discard/reject behavior, but the HA
//     inactive-RG blackhole uses a 4242 priority sentinel and remains the
//     helper's own HAInactive responsibility. RTN_UNREACHABLE is FRR's
//     `reject` form — and, load-bearing for #15742, the kernel form of the
//     cluster-mode Null0 defaults (zebra renders them `unreachable
//     (blackhole)`, `ip route` shows `blackhole default proto static
//     metric 20`): before #15742 they were excluded by the
//     "only discard" rule in TestImportRejectsUnsupportedNegativeRoutes,
//     so a split-RG node's helper FIB had no default at all once the
//     real default was HA-filtered away. RTN_PROHIBIT stays excluded: it
//     is a policy-refusal (ICMP administratively-prohibited), not a
//     routing decision FRR or the operator's statics produce here.
//   - A UNICAST ROUTE NEEDS A GATEWAY, EXCEPT INTERFACE-ONLY EPHEMERAL ROUTES.
//     Ordinary gateway-less unicast routes are directly connected and already
//     reach the FIB from the interface snapshot. Owned RTProtoEphemeral (0x59)
//     routes installed by CNI or Tailscale carry an explicit LinkIndex without
//     a gateway (`dev <iface> proto 0x59`) and are imported as `@<netdev>`
//     device-bound next hops (#19988). Blackhole routes carry no gateway and
//     are handled separately.
//   - AN ECMP ROUTE'S LIVE LEGS ARE IMPORTED WHOLE OR NOT AT ALL. Kernel
//     multipath legs live in RTA_MULTIPATH with route.Gw nil. Every live leg
//     with a gateway is collected; if a live leg is present but carries no
//     gateway the route is REJECTED rather than half-imported, because
//     publishing a subset of an ECMP set is the same defect class as the
//     #1827 half-override the overlay path is built to make impossible.
//     DEAD/LINKDOWN legs (#14950) are not live: they are excluded, and a
//     route with no live leg left is dropped.
//   - DEAD/LINKDOWN SINGLE-PATH ROUTES ARE NOT ADOPTED (#14950), and every
//     surviving gateway leg keeps its explicit LinkIndex binding as
//     `gateway@<netdev>` — see learnedRouteNextHops.
func importableRoute(r netlink.Route, family, tableID int) (LearnedRoute, bool) {
	return importableRouteScoped(r, family, tableID, newLinkNameCache().lookup, newClusterNull0Cache())
}

// importableRouteScoped is importableRoute with the link-name resolver the
// #9512 scoping uses and the #19081 cluster-Null0 provenance cache.
// ImportLearnedRoutes passes one cache of each for the whole dump, so a table
// of routes sharing a handful of links costs a handful of lookups and zebra
// RIB provenance is checked at most once per family when a candidate exists.
func importableRouteScoped(r netlink.Route, family, tableID int, linkName func(int) (string, bool), clusterNull0 *clusterNull0Cache) (LearnedRoute, bool) {
	blackhole := r.Type == unix.RTN_BLACKHOLE
	reject := r.Type == unix.RTN_UNREACHABLE
	if r.Type != unix.RTN_UNICAST && !blackhole && !reject {
		return LearnedRoute{}, false
	}
	if (blackhole || reject) && r.Priority == haInactiveBlackholePriority && int(r.Protocol) != RTProtoEphemeral {
		return LearnedRoute{}, false
	}
	if !learnedRouteProtocols[int(r.Protocol)] {
		return LearnedRoute{}, false
	}
	dst, ok := learnedRouteDestination(r, family)
	if !ok {
		return LearnedRoute{}, false
	}
	mtu := r.MTU
	if mtu < 0 {
		slog.Warn("ignoring negative kernel route MTU in learned route import",
			"table", tableID, "destination", dst, "mtu", mtu)
		mtu = 0
	}
	if blackhole || reject {
		clusterTerminal := isClusterNull0Candidate(r, family, tableID, dst) &&
			clusterNull0.verify(family)
		return LearnedRoute{
			TableID:         tableID,
			Family:          family,
			Metric:          r.Priority,
			Destination:     dst,
			Discard:         blackhole,
			Reject:          reject,
			ClusterTerminal: clusterTerminal,
			Protocol:        rtProtoName(r.Protocol),
			MTU:             mtu,
		}, true
	}
	nextHops, nextHopWeights, ok, unscoped := learnedRouteNextHops(r, linkName)
	if unscoped != nil {
		warnUnscopedLearnedGatewayOnce(tableID, dst, unscoped, r)
		return LearnedRoute{}, false
	}
	if !ok || len(nextHops) == 0 {
		return LearnedRoute{}, false
	}
	return LearnedRoute{
		TableID:        tableID,
		Family:         family,
		Metric:         r.Priority,
		Destination:    dst,
		NextHops:       nextHops,
		NextHopWeights: nextHopWeights,
		Protocol:       rtProtoName(r.Protocol),
		MTU:            mtu,
	}, true
}

// ipNetToPrefixForFamily converts a netlink route/rule prefix into a canonical
// masked netip.Prefix without Go's net.IPNet.String()/IP.To4() IPv4-mapped
// IPv6 folding (#19219). Rejects masks or IP widths that contradict family.
func ipNetToPrefixForFamily(dst *net.IPNet, family int) (netip.Prefix, bool) {
	if dst == nil {
		return netip.Prefix{}, false
	}
	ones, bits := dst.Mask.Size()
	switch family {
	case netlink.FAMILY_V6:
		if len(dst.IP) != net.IPv6len || bits != 128 {
			return netip.Prefix{}, false
		}
		pfx := netip.PrefixFrom(netip.AddrFrom16([16]byte(dst.IP)), ones).Masked()
		if !pfx.IsValid() {
			return netip.Prefix{}, false
		}
		return pfx, true
	case netlink.FAMILY_V4:
		ip4 := dst.IP.To4()
		if ip4 == nil || bits != 32 {
			return netip.Prefix{}, false
		}
		pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), ones).Masked()
		if !pfx.IsValid() {
			return netip.Prefix{}, false
		}
		return pfx, true
	default:
		return netip.Prefix{}, false
	}
}

// FormatIPNetForFamily renders a netlink route/rule prefix without Go's
// net.IPNet.String() IPv4-mapped IPv6 folding (#19219). net.IPNet.String()
// calls IP.To4() and slices Mask[12:], turning FAMILY_V6 ::ffff:192.0.2.0/120
// into "192.0.2.0/24" and ::ffff:0:0/96 into "0.0.0.0/0". Using netip keeps
// 16-byte IPv6 addresses in their "::ffff:a.b.c.d/<len>" form and rejects
// masks or IP widths that contradict the netlink address family.
func FormatIPNetForFamily(dst *net.IPNet, family int) (string, bool) {
	pfx, ok := ipNetToPrefixForFamily(dst, family)
	if !ok {
		return "", false
	}
	return pfx.String(), true
}

// learnedRouteDestination renders the route prefix, normalising the kernel's
// nil-Dst representation of a default route.
//
// The kernel reports 0.0.0.0/0 and ::/0 as a route with no RTA_DST, so Dst
// is nil. That is precisely the DHCP-learned default this import exists to
// capture, so treating a nil Dst as "skip" would silently drop the single
// most important route in the set. Mirrors the same normalisation
// routeToEntry already does for the display path.
func learnedRouteDestination(r netlink.Route, family int) (string, bool) {
	if r.Dst != nil {
		return FormatIPNetForFamily(r.Dst, family)
	}
	switch family {
	case netlink.FAMILY_V6:
		return "::/0", true
	case netlink.FAMILY_V4:
		return "0.0.0.0/0", true
	default:
		return "", false
	}
}

// deadOrLinkDownNexthopFlags are the rtnh_flags bits (rtm_flags for a
// single-path route, rtnh_flags per RTA_MULTIPATH leg) that mark a nexthop
// the kernel itself will not select: RTNH_F_DEAD and RTNH_F_LINKDOWN.
// Other bits sharing the word (RTNH_F_ONLINK, RTM_F_CLONED, ...) do not
// exclude a leg.
const deadOrLinkDownNexthopFlags = int(unix.RTNH_F_DEAD | unix.RTNH_F_LINKDOWN)

func nexthopDeadOrLinkDown(flags int) bool {
	return flags&deadOrLinkDownNexthopFlags != 0
}

// learnedRouteNextHops collects each live gateway leg with its parallel
// Linux weight (`uint32(Hops)+1` for multipath, 1 for a single path). Both
// slices preserve kernel leg order over the surviving legs.
//
// Returns ok=false when the route is an ECMP set with at least one live leg
// that carries no gateway — see the all-or-nothing rule on importableRoute.
// A set whose every leg is dead/linkdown returns no legs (ok=false), so the
// caller drops the route rather than publishing an empty next-hop set.
//
// #14950 (dead/linkdown): DEAD/LINKDOWN legs are excluded before anything
// else. The kernel does not select them, so importing them hands the
// helper FIB egresses the kernel path would never take. Single-path: the
// whole route is unusable. ECMP: only the dead legs drop; live legs keep
// their weights and order. A gateway-less DEAD leg likewise cannot veto
// live legs.
//
// #9512: an IPv6 LINK-LOCAL gateway is meaningless without its link, and the
// wire form has a place for the link: `gateway@interface`, the form the
// configured-route path already emits and the helper already parses. Before
// #9512 the leg's LinkIndex was dropped. The helper then inferred the link by
// scanning connected prefixes, and every addressed interface contributes an
// fe80::/64, so the scan bound whichever interface came FIRST in the snapshot,
// an order-dependent wrong egress for every OSPFv3-learned route (RFC 5340
// makes the link-local address the next hop there).
//
// So each link-local leg is published as `gateway@<netdev>`, using the kernel
// name the helper resolves through its linux-name map. A link-local leg whose
// link cannot be named makes the whole route unimportable (unscoped is set):
// a scope-less link-local next hop has no correct binding to fall back to.
//
// #11389: an ECMP gateway shared by legs on distinct links is also scoped.
// Without the link, identical `gateway` strings resolve by first matching
// connected prefix and collapse those legs onto one egress.
//
// #14950 (explicit binding): EVERY surviving leg carrying an explicit
// LinkIndex is published as `gateway@<netdev>`, not just link-local or
// ambiguous ones. Stripping the binding on an IPv4 or global-IPv6 gateway
// forced the helper to re-infer the egress from connected prefixes, which
// can bind a different interface than the kernel selected. An explicit
// binding whose name cannot be resolved falls back to the bare gateway for
// non-link-local legs (the pre-#14950 inference) rather than refusing a
// route the kernel can use; link-local legs keep the #9512 refusal. Legs
// with no LinkIndex stay bare, unchanged.
func learnedRouteNextHops(r netlink.Route, linkName func(int) (string, bool)) (nhs []string, weights []uint32, ok bool, unscoped net.IP) {
	isEphemeral := int(r.Protocol) == RTProtoEphemeral
	if len(r.MultiPath) > 0 {
		nhs = make([]string, 0, len(r.MultiPath))
		weights = make([]uint32, 0, len(r.MultiPath))
		for _, nh := range r.MultiPath {
			if nh != nil && nexthopDeadOrLinkDown(nh.Flags) {
				continue
			}
			if nh == nil {
				return nil, nil, false, nil
			}
			if nh.Gw == nil {
				if !isEphemeral || nh.LinkIndex <= 0 || linkName == nil {
					return nil, nil, false, nil
				}
				name, found := linkName(nh.LinkIndex)
				if !found || name == "" {
					return nil, nil, false, nil
				}
				nhs = append(nhs, "@"+name)
				weights = append(weights, uint32(nh.Hops)+1)
				continue
			}
			leg, scoped := scopeLearnedGateway(nh.Gw, nh.LinkIndex, linkName)
			if !scoped {
				return nil, nil, false, nh.Gw
			}
			nhs = append(nhs, leg)
			weights = append(weights, uint32(nh.Hops)+1)
		}
		if len(nhs) == 0 {
			return nil, nil, false, nil
		}
		return nhs, weights, true, nil
	}
	if r.Gw == nil {
		if !isEphemeral || r.LinkIndex <= 0 {
			return nil, nil, true, nil
		}
		if nexthopDeadOrLinkDown(r.Flags) || linkName == nil {
			return nil, nil, false, nil
		}
		name, found := linkName(r.LinkIndex)
		if !found || name == "" {
			return nil, nil, false, nil
		}
		return []string{"@" + name}, []uint32{1}, true, nil
	}
	if nexthopDeadOrLinkDown(r.Flags) {
		return nil, nil, false, nil
	}
	leg, scoped := scopeLearnedGateway(r.Gw, r.LinkIndex, linkName)
	if !scoped {
		return nil, nil, false, r.Gw
	}
	return []string{leg}, []uint32{1}, true, nil
}

// scopeLearnedGateway renders one gateway leg. A leg with an explicit
// LinkIndex is published as `gateway@<netdev>` so the helper uses the
// kernel-selected egress instead of re-inferring it (#14950); link-local
// gateways always require that binding (#9512). scoped=false means a
// required link has no resolvable name. A non-link-local leg whose explicit
// binding cannot be named falls back to the bare gateway.
func scopeLearnedGateway(gw net.IP, linkIndex int, linkName func(int) (string, bool)) (string, bool) {
	if linkIndex <= 0 {
		if gw.To4() == nil && gw.IsLinkLocalUnicast() {
			return "", false
		}
		return gw.String(), true
	}
	if linkName != nil {
		if name, ok := linkName(linkIndex); ok && name != "" {
			return gw.String() + "@" + name, true
		}
	}
	if gw.To4() == nil && gw.IsLinkLocalUnicast() {
		return "", false
	}
	return gw.String(), true
}

// learnedRouteLinkNameFn resolves a kernel ifindex to its netdev name.
// Indirected so the importer cells can run without real links.
var learnedRouteLinkNameFn = func(index int) (string, error) {
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		return "", err
	}
	return link.Attrs().Name, nil
}

// linkNameCache memoises learnedRouteLinkNameFn for one import, failures
// included, so a dump costs one lookup per distinct link.
type linkNameCache map[int]string

func newLinkNameCache() linkNameCache { return linkNameCache{} }

func (c linkNameCache) lookup(index int) (string, bool) {
	if name, seen := c[index]; seen {
		return name, name != ""
	}
	name, err := learnedRouteLinkNameFn(index)
	if err != nil {
		name = ""
	}
	c[index] = name
	return name, name != ""
}

// unscopedLearnedGatewayWarned dedups refusals when a link-local or ambiguous
// gateway has no resolvable interface. The importer runs at snapshot-build
// rate, so an unlogged refusal is silent and a logged-every-time one repeats.
// The key names the route and gateway, so a different failure warns again.
var unscopedLearnedGatewayWarned sync.Map

func warnUnscopedLearnedGatewayOnce(tableID int, dst string, gw net.IP, r netlink.Route) {
	key := strconv.Itoa(tableID) + "|" + dst + "|" + gw.String()
	if _, loaded := unscopedLearnedGatewayWarned.LoadOrStore(key, true); loaded {
		return
	}
	slog.Warn("refusing a kernel-learned route: a link-local or ambiguous multipath "+
		"gateway has no resolvable interface, so its egress cannot be preserved (#9512/#11389)",
		"destination", dst, "table", tableID, "gateway", gw.String(),
		"protocol", rtProtoName(r.Protocol))
}

// LearnedRouteTableIDs returns the bounded kernel table set the importer
// should dump: the main table plus every configured routing-instance table.
//
// Passing an explicit set rather than enumerating the kernel's tables keeps
// a table xpf does not own out of the fast path.
func LearnedRouteTableIDs(instanceTableIDs []int) []int {
	out := make([]int, 0, len(instanceTableIDs)+1)
	out = append(out, mainTableID)
	seen := map[int]bool{mainTableID: true}
	for _, id := range instanceTableIDs {
		if id <= 0 || id == mgmtVRFTableID || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// DefaultLearnedRouteCap is the #8355 combined learned-route admission limit
// matching pkg/dataplane/userspace's deadline-derived maxLearnedRoutes()
// (7 MiB at 113 bytes/route = 64956). Shared here so kernel dynamic carve-outs
// (#19426) shed the exact same (table, family, protocol) groups as the helper
// FIB snapshot. Pinned against maxLearnedRoutes() in
// pkg/dataplane/userspace/learned_route_cap_8355_test.go.
const DefaultLearnedRouteCap = 64956

// LearnedRouteQuotaGroup identifies one (table, family, protocol) group shed
// by CapLearnedRouteGroups along with the number of routes it contained.
type LearnedRouteQuotaGroup struct {
	TableID  int
	Family   int
	Protocol string
	Count    int
}

type learnedRouteQuotaKey struct {
	tableID  int
	family   int
	protocol string
}

// CapLearnedRouteGroups sheds whole (table, family, protocol) groups when the
// combined learned route count exceeds limit (#8355, #10824, #11441, #19426).
// Oversized groups (> limit on their own) are shed first; BGP groups are then
// shed before other protocols, and remaining groups are shed largest-first
// with deterministic (family, protocol, tableID) tie-breaking until the
// surviving set fits. No group is partially imported, and the input slice is
// not mutated.
func CapLearnedRouteGroups(routes []LearnedRoute, limit int) ([]LearnedRoute, []LearnedRouteQuotaGroup) {
	if limit <= 0 || len(routes) <= limit {
		return routes, nil
	}

	counts := make(map[learnedRouteQuotaKey]int)
	keys := make([]learnedRouteQuotaKey, 0)
	for i := range routes {
		key := learnedRouteQuotaKey{
			tableID:  routes[i].TableID,
			family:   routes[i].Family,
			protocol: routes[i].Protocol,
		}
		if _, exists := counts[key]; !exists {
			keys = append(keys, key)
		}
		counts[key]++
	}

	dropped := make(map[learnedRouteQuotaKey]struct{})
	remaining := len(routes)
	for _, key := range keys {
		if counts[key] > limit {
			dropped[key] = struct{}{}
			remaining -= counts[key]
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		isBGPi, isBGPj := keys[i].protocol == "bgp", keys[j].protocol == "bgp"
		if isBGPi != isBGPj {
			return isBGPi
		}
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		if keys[i].family != keys[j].family {
			return keys[i].family < keys[j].family
		}
		if keys[i].protocol != keys[j].protocol {
			return keys[i].protocol < keys[j].protocol
		}
		return keys[i].tableID < keys[j].tableID
	})
	for _, key := range keys {
		if remaining <= limit {
			break
		}
		if _, alreadyDropped := dropped[key]; alreadyDropped {
			continue
		}
		dropped[key] = struct{}{}
		remaining -= counts[key]
	}

	if len(dropped) == 0 {
		return routes, nil
	}

	shed := make([]LearnedRouteQuotaGroup, 0, len(dropped))
	for _, key := range keys {
		if _, isShed := dropped[key]; !isShed {
			continue
		}
		shed = append(shed, LearnedRouteQuotaGroup{
			TableID:  key.tableID,
			Family:   key.family,
			Protocol: key.protocol,
			Count:    counts[key],
		})
	}

	kept := make([]LearnedRoute, 0, remaining)
	for i := range routes {
		key := learnedRouteQuotaKey{
			tableID:  routes[i].TableID,
			family:   routes[i].Family,
			protocol: routes[i].Protocol,
		}
		if _, isShed := dropped[key]; !isShed {
			kept = append(kept, routes[i])
		}
	}
	return kept, shed
}

// LearnedRouteQuotaGroupsKey formats a deterministic canonical key for the
// shed (table, family, protocol) groups returned by CapLearnedRouteGroups
// (#19426). Independent of per-group route counts so identical shed sets always
// compare equal; empty string means no groups were shed.
func LearnedRouteQuotaGroupsKey(groups []LearnedRouteQuotaGroup) string {
	if len(groups) == 0 {
		return ""
	}
	ordered := make([]LearnedRouteQuotaGroup, len(groups))
	copy(ordered, groups)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].TableID != ordered[j].TableID {
			return ordered[i].TableID < ordered[j].TableID
		}
		if ordered[i].Family != ordered[j].Family {
			return ordered[i].Family < ordered[j].Family
		}
		return ordered[i].Protocol < ordered[j].Protocol
	})
	var b strings.Builder
	for i, g := range ordered {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(g.TableID))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(g.Family))
		b.WriteByte(':')
		b.WriteString(g.Protocol)
	}
	return b.String()
}

// Compile-time assertion that the vendored netlink route enumerator keeps
// the signature the learnedRouteListFn indirection assumes. A drift in the
// library would otherwise surface only as a build break inside the snapshot
// path, or — if the seam were ever reassigned in a test — not at all.
var _ func(int, *netlink.Route, uint64) ([]netlink.Route, error) = learnedRouteListFn
