package l2announce

import (
	"log/slog"
	"net"
	"reflect"
	"sort"
)

// AnnounceKind classifies one failover announcement target (#17052).
type AnnounceKind int

const (
	AnnounceVIP AnnounceKind = iota
	AnnounceRouterLL
	AnnouncePoolV4
	AnnouncePoolV6
)

func (k AnnounceKind) String() string {
	switch k {
	case AnnounceVIP:
		return "vip"
	case AnnounceRouterLL:
		return "router-ll"
	case AnnouncePoolV4:
		return "pool-v4"
	case AnnouncePoolV6:
		return "pool-v6"
	default:
		return "unknown"
	}
}

// AnnounceTarget is one (iface, IP, kind) announcement. Burst is the
// per-target frame count AFTER clamping: VIP and router-LL targets carry the
// clamped per-RG burst count; pool targets carry 1 (breadth, not depth — #8405).
type AnnounceTarget struct {
	Iface   string
	IP      net.IP
	SrcMAC  net.HardwareAddr // optional explicit Ethernet/ARP/NDP source MAC (e.g., RFC VRRP vMAC, #20933)
	Kind    AnnounceKind
	Burst   int
	ProbeIP net.IP // VIP v4 only: gateway probe target (network+1), nil to skip; derivation lives in pkg/vrrp
}

// DefaultAnnounceBurstCount is the per-VIP gratuitous-ARP / unsolicited-NA
// burst count used when a caller does not configure a positive value.
const DefaultAnnounceBurstCount = 3

// EffectiveAnnounceBurstCount resolves a caller-supplied configured burst count
// (<=0 yields DefaultAnnounceBurstCount = 3) and applies clamp when non-nil.
// Production callers pass config.ClampGratuitousARPCount so the #5695 runtime
// safety ceiling stays single-sourced in pkg/config without coupling this leaf
// package to pkg/config (#17325).
func EffectiveAnnounceBurstCount(configured int, clamp func(int) (int, bool)) (count int, clamped bool) {
	if configured <= 0 {
		return DefaultAnnounceBurstCount, false
	}
	if clamp != nil {
		if c, was := clamp(configured); was {
			return c, true
		}
	}
	return configured, false
}

// AnnounceTargetsFromVIPMap builds VIP targets from an explicit
// iface->CIDRs map (pkg/vrrp's per-instance snapshot shape), filling
// ProbeIP via derive. Burst is the caller's already-clamped count.
func AnnounceTargetsFromVIPMap(vipMap map[string][]string, burst int, derive func(*net.IPNet) (net.IP, bool)) []AnnounceTarget {
	ifNames := make([]string, 0, len(vipMap))
	for n := range vipMap {
		ifNames = append(ifNames, n)
	}
	sort.Strings(ifNames)
	var targets []AnnounceTarget
	for _, ifName := range ifNames {
		for _, cidr := range vipMap[ifName] {
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			t := AnnounceTarget{Iface: ifName, IP: ip, Kind: AnnounceVIP, Burst: burst}
			if derive != nil && ip.To4() != nil {
				if gw, ok := derive(ipNet); ok && !gw.Equal(ip.To4()) {
					t.ProbeIP = gw
				}
			}
			targets = append(targets, t)
		}
	}
	return targets
}

// PoolAnnounceMaxAddresses bounds how many pool addresses one RG
// ownership change announces across both address families (#8405/#19475;
// see daemon_ha_vip.go history). Attempted sends count, not only successes.
// When both IPv4 and IPv6 pool targets are present and their combined count
// exceeds this cap, poolFamilyBudgets guarantees each family up to half the
// budget and rolls any unused share over to the other family so neither
// family can starve the other.
const PoolAnnounceMaxAddresses = 64

// Sender seams so tests can capture the frame sequence without AF_PACKET I/O.
// Production wiring is the gated burst senders in garp_na.go (same package).
var (
	announceGARPBurstFn    = SendGratuitousARPBurstGated
	announceNABurstFn      = SendGratuitousIPv6BurstGated
	announceProxyNABurstFn = SendProxyGratuitousIPv6BurstGated
	announceARPProbeFn     = SendARPProbe
)

// AnnounceSender captures the send seams SendAnnounceTargets uses, so
// callers that already own seams (pkg/daemon's direct*Fn, pkg/vrrp's
// garpBurstFn) can inject THEIR captured senders and keep their existing
// tests observing the shared engine. A nil field falls back to the
// package default above.
type AnnounceSender struct {
	GARP    func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	NA      func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	ProxyNA func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	Probe   func(iface string, senderIP, targetIP net.IP) error
}

func (s AnnounceSender) garp() func(string, net.IP, int, BurstStillValid) error {
	if s.GARP != nil {
		return s.GARP
	}
	return announceGARPBurstFn
}

func (s AnnounceSender) na() func(string, net.IP, int, BurstStillValid) error {
	if s.NA != nil {
		return s.NA
	}
	return announceNABurstFn
}

func (s AnnounceSender) proxyNA() func(string, net.IP, int, BurstStillValid) error {
	if s.ProxyNA != nil {
		return s.ProxyNA
	}
	return announceProxyNABurstFn
}

func sameFuncPtr(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func (s AnnounceSender) sendGARPWithMAC(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) (bool, error) {
	fn := s.garp()
	if sameFuncPtr(fn, SendGratuitousARPBurstGated) {
		if len(srcMAC) == 6 {
			return sendGratuitousARPBurstGatedWithMACDetailed(iface, ip, srcMAC, count, stillValid)
		}
		return sendGratuitousARPBurstGatedDetailed(iface, ip, count, stillValid)
	}
	err := fn(iface, ip, count, stillValid)
	return err == nil, err
}

func (s AnnounceSender) sendNAWithMAC(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) (bool, error) {
	fn := s.na()
	if sameFuncPtr(fn, SendGratuitousIPv6BurstGated) {
		if len(srcMAC) == 6 {
			return sendGratuitousIPv6BurstGatedWithMACDetailed(iface, ip, srcMAC, count, stillValid)
		}
		return sendGratuitousIPv6BurstGatedDetailed(iface, ip, count, stillValid)
	}
	err := fn(iface, ip, count, stillValid)
	return err == nil, err
}

func (s AnnounceSender) sendGARP(iface string, ip net.IP, count int, stillValid BurstStillValid) (bool, error) {
	return s.sendGARPWithMAC(iface, ip, nil, count, stillValid)
}

func (s AnnounceSender) sendNA(iface string, ip net.IP, count int, stillValid BurstStillValid) (bool, error) {
	return s.sendNAWithMAC(iface, ip, nil, count, stillValid)
}

func (s AnnounceSender) sendProxyNA(iface string, ip net.IP, count int, stillValid BurstStillValid) (bool, error) {
	fn := s.proxyNA()
	if sameFuncPtr(fn, SendProxyGratuitousIPv6BurstGated) {
		return sendProxyGratuitousIPv6BurstGatedDetailed(iface, ip, count, stillValid)
	}
	err := fn(iface, ip, count, stillValid)
	return err == nil, err
}

func (s AnnounceSender) probe() func(string, net.IP, net.IP) error {
	if s.Probe != nil {
		return s.Probe
	}
	return announceARPProbeFn
}

// AnnounceResult reports the emitted target results and first error to callers.
type AnnounceResult struct {
	Sent            int // targets whose first frame succeeded
	PoolAttempted   int
	PoolV4Attempted int
	PoolV6Attempted int
	PoolTruncated   bool
	PoolV4Truncated bool
	PoolV6Truncated bool
	FirstErr        error
	ProbeSucceeded  bool // a gateway ARP probe succeeded (#17052: lets the VRRP leg log probe success independent of the GARP result)
}

// poolFamilyBudgets splits maxTotal across IPv4 and IPv6 pool targets so
// neither family can starve the other when total targets exceed maxTotal
// (#19475). Each family is guaranteed up to maxTotal/2 slots; any unused
// share from a smaller family rolls over to the other family so single-family
// or lopsided dual-stack pools still use the full maxTotal budget while
// keeping total synchronous failover pool sends bounded at maxTotal.
func poolFamilyBudgets(v4Total, v6Total, maxTotal int) (v4Budget, v6Budget int) {
	if maxTotal <= 0 {
		return 0, 0
	}
	if v4Total+v6Total <= maxTotal {
		return v4Total, v6Total
	}
	half := maxTotal / 2
	if v4Total <= half {
		return v4Total, maxTotal - v4Total
	}
	if v6Total <= half {
		return maxTotal - v6Total, v6Total
	}
	return half, maxTotal - half
}

// SendAnnounceTargets emits the frame sequence for targets in order:
// VIP v4 = GARP burst + gateway probe, VIP v6 / router-LL = NA burst,
// pool v4 = single GARP, pool v6 = single proxy NA. stillValid gates
// every target (VIP GARP/NA, gateway ARP probe, router-LL NA, and pool
// targets) before each send as well as follow-up frames inside the gated
// senders, so a mid-sweep abdication stops all remaining announcements
// rather than lying (#8405, #20438). Pool breadth is truncated at
// PoolAnnounceMaxAddresses attempted sends across both families using
// work-conserving fair-share per-family budgets (#19475), so a large IPv4
// proxy-ARP block compiled ahead of proxy-NDP cannot starve IPv6 (or vice
// versa) and exhausting one family's share never aborts remaining targets.
// Per-target failures are logged once per target (never per frame) and do
// not stop the sweep, matching both engines' historic behaviour.
func SendAnnounceTargets(targets []AnnounceTarget, stillValid BurstStillValid, sender AnnounceSender) AnnounceResult {
	var res AnnounceResult
	var v4Total, v6Total int
	for _, t := range targets {
		switch t.Kind {
		case AnnouncePoolV4:
			v4Total++
		case AnnouncePoolV6:
			v6Total++
		}
	}
	v4Budget, v6Budget := poolFamilyBudgets(v4Total, v6Total, PoolAnnounceMaxAddresses)

	for _, t := range targets {
		switch t.Kind {
		case AnnounceVIP:
			if stillValid != nil && !stillValid() {
				return res
			}
			if t.IP.To4() != nil {
				// Probe fires even when the GARP burst errors (both
				// historic engines did this): the probe is an
				// independent rebind path for routers that ignore
				// broadcast GARP. It does not count as announced.
				sent, err := sender.sendGARPWithMAC(t.Iface, t.IP, t.SrcMAC, t.Burst, stillValid)
				if err != nil {
					slog.Warn("announce: GARP failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
					res.noteErr(err)
				} else if !sent {
					return res
				} else {
					res.Sent++
				}
				if t.ProbeIP != nil {
					if stillValid != nil && !stillValid() {
						return res
					}
					if err := sender.probe()(t.Iface, t.IP.To4(), t.ProbeIP); err != nil {
						slog.Warn("announce: ARP probe failed", "iface", t.Iface, "gw", t.ProbeIP, "err", err)
					} else {
						res.ProbeSucceeded = true
					}
				}
			} else {
				sent, err := sender.sendNAWithMAC(t.Iface, t.IP, t.SrcMAC, t.Burst, stillValid)
				if err != nil {
					slog.Warn("announce: IPv6 NA failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
					res.noteErr(err)
					continue
				}
				if !sent {
					return res
				}
				res.Sent++
			}
		case AnnounceRouterLL:
			if stillValid != nil && !stillValid() {
				return res
			}
			sent, err := sender.sendNA(t.Iface, t.IP, t.Burst, stillValid)
			if err != nil {
				slog.Warn("announce: router link-local NA failed", "iface", t.Iface, "ip", t.IP, "err", err)
				res.noteErr(err)
				continue
			}
			if !sent {
				return res
			}
			res.Sent++
		case AnnouncePoolV4:
			if res.PoolV4Attempted >= v4Budget {
				if !res.PoolV4Truncated {
					if stillValid != nil && !stillValid() {
						return res
					}
					res.PoolV4Truncated = true
					res.PoolTruncated = true
				}
				continue
			}
			if stillValid != nil && !stillValid() {
				return res
			}
			res.PoolV4Attempted++
			res.PoolAttempted++
			sent, err := sender.sendGARP(t.Iface, t.IP, 1, stillValid)
			if err != nil {
				slog.Warn("announce: pool announce failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
				res.noteErr(err)
				continue
			}
			if !sent {
				return res
			}
			res.Sent++
		case AnnouncePoolV6:
			if res.PoolV6Attempted >= v6Budget {
				if !res.PoolV6Truncated {
					if stillValid != nil && !stillValid() {
						return res
					}
					res.PoolV6Truncated = true
					res.PoolTruncated = true
				}
				continue
			}
			if stillValid != nil && !stillValid() {
				return res
			}
			res.PoolV6Attempted++
			res.PoolAttempted++
			sent, err := sender.sendProxyNA(t.Iface, t.IP, 1, stillValid)
			if err != nil {
				slog.Warn("announce: pool announce failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
				res.noteErr(err)
				continue
			}
			if !sent {
				return res
			}
			res.Sent++
		}
	}
	return res
}

func (r *AnnounceResult) noteErr(err error) {
	if r.FirstErr == nil {
		r.FirstErr = err
	}
}
