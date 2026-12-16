package vrrp

import (
	"fmt"
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/config"
)

// splitVIPsByFamily parses a configured virtual-address list into the
// per-family net.IP slices a VRRPv3 advertisement carries, via
// config.ParseVRRPVIP — the single repo-wide VIP parse (#17150).
// Unparseable entries (including malformed CIDRs such as
// "10.0.0.1/33") are skipped, exactly as the send path has always
// done for entries it could not parse.
//
// This is the SINGLE source of per-family address parsing. sendAdvert calls it
// with the instance's canonical unique VIP set; checkAdvertCapacity canonical-
// deduplicates first and then uses the same parser, so the capacity guard and
// packet builder cannot disagree about the number of addresses (#6779).
func splitVIPsByFamily(vips []string) (v4Addrs, v6Addrs []net.IP) {
	for _, vip := range vips {
		p, ok := config.ParseVRRPVIP(vip)
		if !ok {
			continue
		}
		if p.Addr().Is4() {
			v4Addrs = append(v4Addrs, net.IP(p.Addr().AsSlice()).To4())
		} else {
			v6Addrs = append(v6Addrs, net.IP(p.Addr().AsSlice()).To16())
		}
	}
	return v4Addrs, v6Addrs
}

// ifaceMTU extracts a positive L3 MTU from iface, or returns 0 when iface is
// nil or carries no MTU (synthetic unit-test interfaces).
func ifaceMTU(iface *net.Interface) int {
	if iface == nil || iface.MTU <= 0 {
		return 0
	}
	return iface.MTU
}

// checkAdvertCapacity reports why the given configured virtual-address set cannot
// produce a legal VRRPv3 advertisement, or nil if it can (#6779).
//
// It checks the UPPER bound only: more addresses of one family than the advert
// can express. Marshal range-checks len(IPAddresses) against
// MinAdvertAddrCount..MaxAdvertAddrCount and returns an error rather than
// truncating the u8 Count byte (#5090), so an oversized family makes every
// Marshal call for that family fail. The per-family ceiling is
// MaxConfiguredVIPs, which is one lower for IPv6 because sendPacketIPv6
// prepends the mandatory link-local before Marshal.
//
// Deliberately NOT checked here: an EMPTY (or entirely unparseable) VIP list.
// sendAdvert emits a per-family advert only when that family has at least one
// address, so a VIP-less instance also holds its group without ever
// advertising — but it claims no addresses, so there is nothing for a
// second master to collide over, and it is a distinct defect from the
// oversized set this guard exists for. Folding it in here would also change
// the behaviour of every VIP-less instance in one step; that belongs in its
// own change rather than riding along with this fix.
//
// Why this is fatal rather than degraded: even though sendAdvert surfaces TX
// failures via per-family counters and rate-limited warnings (#20341), a node
// that has claimed ownership and cannot emit a legal unfragmented advert holds
// the VIPs while putting nothing on the wire — the peer's masterDownTimer
// expires and it promotes too, so both nodes answer ARP/NDP for the same VIP
// (dual-master), or, if the peer shares the same unsendable config, the VIP is
// stranded with no advertising owner.
//
// The check is per-family and ANY failing configured family fails the whole
// instance: the families share one VRID and one ownership claim, so a family
// that cannot advertise is a family whose peer will elect a second master for
// addresses this node is already answering for. That mirrors the #5082
// "required VIP set" rule, where a partially-actuated VIP set is also refused
// rather than partially claimed.
//
// The predicate is pure for a given VIP list. It is evaluated at construction
// and again when updateVIPs changes the live configuration (#10780).
func checkAdvertCapacity(vips []string) error {
	return checkAdvertCapacityForMTU(vips, 0)
}

// checkAdvertCapacityForMTU checks both the RFC 5798 1-byte Count field
// ceiling and, when mtu > 0, that the resulting IPv4/IPv6 advertisement fits
// unfragmented inside interface L3 MTU mtu (#6779, #19453). On Linux, an IPv6
// advert exceeding MTU fragments with Next-Header 44 (Fragment), which both
// vrrpCBPFFilter and walkIPv6ExtHeaders unconditionally drop — causing peer
// masterDownTimer expiry and dual-MASTER.
func checkAdvertCapacityForMTU(vips []string, mtu int) error {
	v4Addrs, v6Addrs := splitVIPsByFamily(config.DedupeVRRPVIPs(vips))

	if n := len(v4Addrs); n > MaxConfiguredVIPs(false) {
		return fmt.Errorf("%d IPv4 virtual addresses exceed the %d that fit in a "+
			"VRRPv3 advertisement (RFC 5798 §5.2.4 Count IPvX Addr is one byte); "+
			"every IPv4 advert would fail to build", n, MaxConfiguredVIPs(false))
	}
	if n := len(v6Addrs); n > MaxConfiguredVIPs(true) {
		return fmt.Errorf("%d IPv6 virtual addresses exceed the %d that fit in a "+
			"VRRPv3 advertisement (RFC 5798 §5.2.4 Count IPvX Addr is one byte, and "+
			"§6.1 reserves the first slot for the mandatory link-local prepend); "+
			"every IPv6 advert would fail to build", n, MaxConfiguredVIPs(true))
	}
	if mtu > 0 {
		if n := len(v4Addrs); n > MaxConfiguredVIPsForMTU(false, mtu) {
			pktLen := config.VRRPAdvertPacketLen(false, n)
			return fmt.Errorf("%d IPv4 virtual addresses produce a %d-byte IPv4 "+
				"VRRPv3 advertisement exceeding interface MTU %d (max %d VIPs); "+
				"fragmented adverts are dropped by peers",
				n, pktLen, mtu, MaxConfiguredVIPsForMTU(false, mtu))
		}
		if n := len(v6Addrs); n > MaxConfiguredVIPsForMTU(true, mtu) {
			pktLen := config.VRRPAdvertPacketLen(true, n)
			return fmt.Errorf("%d IPv6 virtual addresses produce a %d-byte IPv6 "+
				"VRRPv3 advertisement exceeding interface MTU %d (max %d VIPs); "+
				"fragmented adverts (Next-Header 44) are dropped by peers",
				n, pktLen, mtu, MaxConfiguredVIPsForMTU(true, mtu))
		}
	}
	return nil
}

// instanceAdvertCapacityErr evaluates checkAdvertCapacityForMTU for a new
// instance's configured VIP set and interface MTU, emitting the single
// operator-facing Error for it (#6779, #19453).
//
// VIP-set and MTU changes are applied in place, so updateVIPs /
// updateInterfaceMTU re-evaluate this predicate and emit the same Error for a
// newly invalid set. becomeMaster consults the stored result on every
// promotion attempt without re-parsing the list — and, more importantly,
// without re-logging: that path retries every masterDownInterval (~97ms for a
// RETH instance), so an Error there would put ~10 lines/second into the
// journal for as long as the bad config is loaded, exactly the flooding
// CLAUDE.md's logging rules forbid.
func instanceAdvertCapacityErr(cfg Instance, mtu int) error {
	err := checkAdvertCapacityForMTU(cfg.VirtualAddresses, mtu)
	if err != nil {
		slog.Error("vrrp: configured virtual addresses cannot produce a legal "+
			"advertisement; this instance will never claim MASTER (fail-closed)",
			"key", StateKey(cfg.Interface, cfg.GroupID, cfg.Family),
			"vip_count", len(cfg.VirtualAddresses), "mtu", mtu, "err", err)
	}
	return err
}
