package l2announce

import (
	"log/slog"
	"net"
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
// ownership change announces (#8405; see daemon_ha_vip.go history).
// Attempted sends count, not only successes.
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

func (s AnnounceSender) probe() func(string, net.IP, net.IP) error {
	if s.Probe != nil {
		return s.Probe
	}
	return announceARPProbeFn
}

// AnnounceResult reports the emitted target results and first error to callers.
type AnnounceResult struct {
	Sent           int // targets whose first frame succeeded
	PoolAttempted  int
	PoolTruncated  bool
	FirstErr       error
	ProbeSucceeded bool // a gateway ARP probe succeeded (#17052: lets the VRRP leg log probe success independent of the GARP result)
}

// SendAnnounceTargets emits the frame sequence for targets in order:
// VIP v4 = GARP burst + gateway probe, VIP v6 / router-LL = NA burst,
// pool v4 = single GARP, pool v6 = single proxy NA. stillValid gates
// follow-up frames (inside the gated senders) and, for pool targets, is
// consulted before each send so a mid-announce abdication stops rather
// than lies (#8405). Pool breadth is truncated at
// PoolAnnounceMaxAddresses attempted sends. Per-target failures are
// logged once per target (never per frame) and do not stop the sweep,
// matching both engines' historic behaviour.
func SendAnnounceTargets(targets []AnnounceTarget, stillValid BurstStillValid, sender AnnounceSender) AnnounceResult {
	var res AnnounceResult
	poolAttempted := 0
	for _, t := range targets {
		switch t.Kind {
		case AnnounceVIP:
			if t.IP.To4() != nil {
				// Probe fires even when the GARP burst errors (both
				// historic engines did this): the probe is an
				// independent rebind path for routers that ignore
				// broadcast GARP. It does not count as announced.
				if err := sender.garp()(t.Iface, t.IP, t.Burst, stillValid); err != nil {
					slog.Warn("announce: GARP failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
					res.noteErr(err)
				} else {
					res.Sent++
				}
				if t.ProbeIP != nil {
					if err := sender.probe()(t.Iface, t.IP.To4(), t.ProbeIP); err != nil {
						slog.Warn("announce: ARP probe failed", "iface", t.Iface, "gw", t.ProbeIP, "err", err)
					} else {
						res.ProbeSucceeded = true
					}
				}
			} else {
				if err := sender.na()(t.Iface, t.IP, t.Burst, stillValid); err != nil {
					slog.Warn("announce: IPv6 NA failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
					res.noteErr(err)
					continue
				}
				res.Sent++
			}
		case AnnounceRouterLL:
			if err := sender.na()(t.Iface, t.IP, t.Burst, stillValid); err != nil {
				slog.Warn("announce: router link-local NA failed", "iface", t.Iface, "ip", t.IP, "err", err)
				res.noteErr(err)
				continue
			}
			res.Sent++
		case AnnouncePoolV4, AnnouncePoolV6:
			if stillValid != nil && !stillValid() {
				return res
			}
			if poolAttempted >= PoolAnnounceMaxAddresses {
				res.PoolAttempted = poolAttempted
				res.PoolTruncated = true
				return res
			}
			poolAttempted++
			var err error
			if t.Kind == AnnouncePoolV4 {
				err = sender.garp()(t.Iface, t.IP, 1, stillValid)
			} else {
				err = sender.proxyNA()(t.Iface, t.IP, 1, stillValid)
			}
			if err != nil {
				slog.Warn("announce: pool announce failed", "iface", t.Iface, "ip", t.IP, "kind", t.Kind.String(), "err", err)
				res.noteErr(err)
				continue
			}
			res.Sent++
		}
	}
	res.PoolAttempted = poolAttempted
	return res
}

func (r *AnnounceResult) noteErr(err error) {
	if r.FirstErr == nil {
		r.FirstErr = err
	}
}
