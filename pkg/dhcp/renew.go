package dhcp

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
)

// leaseInterfaceMatches binds a renewal to the interface that owns the
// committed lease. The nclient sockets are also opened on ifaceName, but the
// ownership check prevents a stale lease from one interface being renewed by
// another client instance.
func leaseInterfaceMatches(ifaceName string, prev *Lease) bool {
	return prev != nil && prev.Interface == ifaceName
}

// v4RenewMatcher accepts only a reply tied to req's transaction and client
// hardware identity. nclient4's receive loop also filters packets by the
// interface-bound socket and client hardware address; repeat the transaction
// and hardware checks here so the acceptance predicate is explicit and
// testable. During RENEWING, ACK and NAK must identify the granting server.
// During REBINDING any server may answer (RFC 2131 §4.3.2), so only a
// present, valid server-identifier is required; the reply's server is
// stored as the new binding by leaseFromACKv4. A non-nil manager records
// server-identity rejections.
func v4RenewMatcher(m *Manager, req *dhcpv4.DHCPv4, prev *Lease, rebind bool) nclient4.Matcher {
	var expectedServer net.IP
	if prev != nil && prev.serverID.IsValid() {
		expectedServer = net.IP(prev.serverID.AsSlice())
	}
	typeMatch := nclient4.IsMessageType(dhcpv4.MessageTypeAck, dhcpv4.MessageTypeNak)
	return func(resp *dhcpv4.DHCPv4) bool {
		if req == nil || resp == nil ||
			resp.TransactionID != req.TransactionID ||
			len(req.ClientHWAddr) == 0 ||
			!bytes.Equal(resp.ClientHWAddr, req.ClientHWAddr) ||
			!typeMatch(resp) {
			return false
		}
		serverID := resp.ServerIdentifier()
		if len(serverID) == 0 || serverID.To4() == nil ||
			(!rebind && (expectedServer == nil ||
				!nclient4.IsCorrectServer(expectedServer)(resp))) {
			if m != nil {
				m.renewV4ServerIdentityRejects.Add(1)
			}
			return false
		}
		return true
	}
}

// v6RenewMatcher accepts only a Reply tied to req's transaction and client
// DUID. nclient6 receives from the interface-bound socket and keys its
// queue by transaction ID; the explicit transaction/client checks keep the
// acceptance predicate testable. During RENEW the Reply must identify the
// granting server DUID; during REBIND any server may answer (RFC 8415
// §18.2.5), so a present server DUID suffices for an extending Reply and
// parseV6ReplyChecked stores it as the new binding.
//
// #14997 (D40-03): a non-granting REBIND responder may extend the held
// bindings but must not tear them down. Before this gate, any host that
// learned the transaction ID and client DUID could answer the multicast
// REBIND with an IA_PD NoPrefixAvail status, valid-lifetime-0 IA_NA /
// IA_PD options, or a non-Success status and clear the WAN lease and
// every delegated prefix in one packet (the run-loop pdRefused clear,
// the errV6AddrInvalidated deconfigure, and the per-prefix withdrawal
// reconcile). RFC 8415 §18.2.5 lets any server answer a Rebind, but only
// about bindings it actually has (§18.2.10/§21: a Reply from a different
// server must not replace the binding mid-renewal); teardown content is
// therefore accepted only from the granting server. A non-nil manager
// records server-identity and teardown rejections.
//
// #16423 (R3-F04-05): the teardown predicate alone still let a
// non-granting REBIND responder replace the held binding by omission:
// a Reply whose requested IA_NA carries only a different live IAADDR
// (and no zero-lifetime element) passed as a "pure extension", and the
// single-address lease model then swapped to it — commitLease removed
// the held WAN address in one packet. RFC 8415 §18.2.10.1 requires the
// client to leave unchanged any lease recorded in the IA but not
// included in the server's IA, and to add only new leases; omission
// plus a different live element is therefore not an extension, so the
// same content gate rejects it (counted as a teardown reject).
func v6RenewMatcher(m *Manager, req *dhcpv6.Message, prev *Lease, rebind bool) nclient6.Matcher {
	var expectedServer dhcpv6.DUID
	if prev != nil {
		expectedServer = prev.v6ServerDUID
	}
	var clientID dhcpv6.DUID
	if req != nil {
		clientID = req.Options.ClientID()
	}
	return func(resp *dhcpv6.Message) bool {
		if req == nil || resp == nil ||
			resp.TransactionID != req.TransactionID ||
			clientID == nil ||
			!sameDUID(resp.Options.ClientID(), clientID) ||
			resp.MessageType != dhcpv6.MessageTypeReply {
			return false
		}
		serverID := resp.Options.ServerID()
		if serverID == nil || (!rebind && (expectedServer == nil || !sameDUID(serverID, expectedServer))) {
			if m != nil {
				m.renewV6ServerIdentityRejects.Add(1)
			}
			return false
		}
		if rebind && !sameDUID(serverID, expectedServer) && v6ReplyTearsDownHeldBinding(req, resp) {
			if m != nil {
				m.renewV6TeardownRejects.Add(1)
			}
			return false
		}
		return true
	}
}

// v6ReplyTearsDownHeldBinding reports whether a Reply carries any
// content the renew/rebind path turns into lease or delegation
// teardown: a non-Success status at message or requested-IA level, an
// IAADDR for a requested IA_NA with valid-lifetime 0 (the held address
// when it is the only address, RFC 8415 §18.2.10.1), an IAPREFIX for a
// requested IA_PD with valid-lifetime 0 (§12.1 withdrawal), or — #16423
// — a requested IA that omits a held binding element while offering a
// different live one in its place. Pure extensions — every requested IA
// successful, every held element still present and live, and any
// additional element merely added — report false, so the #14600
// failover partner path is unaffected. Status/IAID discipline mirrors
// v6ReplyMatches and the parse layer (#10858): only IAs the request
// actually asked for count.
//
// Held-element comparison is keyed on the REQUEST echo (which
// buildV6RenewMessage derives from prev/prevPDs), because the REBIND
// gate already runs before parse. When the request echoes a held
// IAADDR/IAPREFIX, a matched Reply IA is a replacement — and hence
// teardown — when no live element equals the held one. An omitted IA,
// or a matched IA carrying no live replacement element, stays silence
// (#1844 retain-on-silence / #15071 carry-forward), not teardown: the
// renew path already keeps the held binding in that shape, so only
// omission-plus-replacement is refused.
func v6ReplyTearsDownHeldBinding(req, resp *dhcpv6.Message) bool {
	if req == nil || resp == nil {
		return false
	}
	if !v6MessageStatusOK(resp) {
		return true
	}
	for _, want := range req.Options.IANA() {
		heldAddrs := v6HeldIANAAddrs(want)
		for _, got := range resp.Options.IANA() {
			if got.IaId != want.IaId {
				continue
			}
			if !v6StatusOK(got.Options.Status()) {
				return true
			}
			hasLive := false
			for _, addr := range got.Options.Addresses() {
				if addr != nil && addr.ValidLifetime == 0 {
					return true
				}
				if addr != nil && addr.ValidLifetime > 0 {
					hasLive = true
				}
			}
			// Replacement: the Reply offers a live address for this IA
			// but none of them is a held address the client asked to
			// renew. RFC 8415 §18.2.10.1 leaves an omitted held lease
			// unchanged; xpf's single-address lease would instead swap
			// to the offered one and remove the held address.
			if hasLive && len(heldAddrs) > 0 && !v6ReplyKeepsHeldAddr(got, heldAddrs) {
				return true
			}
		}
	}
	for _, want := range req.Options.IAPD() {
		heldPrefixes := v6HeldIAPDPrefixes(want)
		for _, got := range resp.Options.IAPD() {
			if got.IaId != want.IaId {
				continue
			}
			if !v6StatusOK(got.Options.Status()) {
				return true
			}
			hasLive := false
			for _, prefix := range got.Options.Prefixes() {
				if prefix != nil && prefix.ValidLifetime == 0 {
					return true
				}
				if prefix != nil && prefix.ValidLifetime > 0 {
					hasLive = true
				}
			}
			// IA_PD omission alone never tears down (reconcile retains
			// co-held prefixes, #4874 B), and a Reply may legitimately
			// renew a subset while adding another. A replacement matters
			// only when the Reply abandons EVERY held prefix in this IA
			// while offering a live one: that shape cannot occur from a
			// partner that holds the binding (it would echo at least one
			// held prefix), and admitting it would hand the delegation
			// set to a non-granting server. Subset renewals that keep at
			// least one held prefix still pass.
			if hasLive && len(heldPrefixes) > 0 && !v6ReplyKeepsAnyHeldPrefix(got, heldPrefixes) {
				return true
			}
		}
	}
	return false
}

// v6HeldIANAAddrs returns the live addresses the RENEW/REBIND request
// echoes for one IA_NA — the held binding elements a Reply must keep to
// count as an extension (#16423). Zero-lifetime echoes carry no held
// element to protect.
func v6HeldIANAAddrs(ia *dhcpv6.OptIANA) []netip.Addr {
	if ia == nil {
		return nil
	}
	var held []netip.Addr
	for _, addr := range ia.Options.Addresses() {
		if addr == nil || addr.ValidLifetime == 0 || addr.IPv6Addr == nil {
			continue
		}
		if a, ok := netip.AddrFromSlice(addr.IPv6Addr); ok {
			held = append(held, a)
		}
	}
	return held
}

// v6ReplyKeepsHeldAddr reports whether a Reply IA_NA still carries at
// least one held address with a live valid-lifetime (#16423).
func v6ReplyKeepsHeldAddr(ia *dhcpv6.OptIANA, held []netip.Addr) bool {
	if ia == nil {
		return false
	}
	for _, addr := range ia.Options.Addresses() {
		if addr == nil || addr.ValidLifetime == 0 || addr.IPv6Addr == nil {
			continue
		}
		a, ok := netip.AddrFromSlice(addr.IPv6Addr)
		if !ok {
			continue
		}
		for _, h := range held {
			if a == h {
				return true
			}
		}
	}
	return false
}

// v6HeldIAPDPrefixes returns the live prefixes the RENEW/REBIND request
// echoes for one IA_PD (#16423). Hint-only echoes (prefix address
// unspecified, as buildV6RenewMessage sends when no delegation is held)
// carry no held element to protect.
func v6HeldIAPDPrefixes(ia *dhcpv6.OptIAPD) []netip.Prefix {
	if ia == nil {
		return nil
	}
	var held []netip.Prefix
	for _, prefix := range ia.Options.Prefixes() {
		if prefix == nil || prefix.ValidLifetime == 0 || prefix.Prefix == nil {
			continue
		}
		ones, bits := prefix.Prefix.Mask.Size()
		if bits != 128 || ones == 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(prefix.Prefix.IP)
		if !ok || ip.IsUnspecified() {
			continue
		}
		held = append(held, netip.PrefixFrom(ip, ones).Masked())
	}
	return held
}

// v6ReplyKeepsAnyHeldPrefix reports whether a Reply IA_PD still carries
// at least one held prefix with a live valid-lifetime (#16423). Prefix
// identity is the masked prefix, matching reconcileDelegatedPDs.
func v6ReplyKeepsAnyHeldPrefix(ia *dhcpv6.OptIAPD, held []netip.Prefix) bool {
	if ia == nil {
		return false
	}
	for _, prefix := range ia.Options.Prefixes() {
		if prefix == nil || prefix.ValidLifetime == 0 || prefix.Prefix == nil {
			continue
		}
		ones, bits := prefix.Prefix.Mask.Size()
		if bits != 128 || ones == 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(prefix.Prefix.IP)
		if !ok {
			continue
		}
		candidate := netip.PrefixFrom(ip, ones).Masked()
		for _, h := range held {
			if candidate == h {
				return true
			}
		}
	}
	return false
}

// This file holds the RFC-correct renewal path (#2994). Before #2994 the
// run loops ran a full DORA (v4) / Rapid-Solicit (v6) at every T1/T2,
// which is wire-level re-acquisition, not renewal: it broadcasts a fresh
// server-selection, can move the lease to a different server, and churns
// the address (and therefore interface-DDNS, FRR routes, ip-monitoring).
// RFC 2131 §4.4.5 / RFC 8415 §18.2.4-5 require a unicast RENEW to the
// granting server at T1, a broadcast/multicast REBIND at T2, and only a
// fresh DISCOVER/SOLICIT once the lease has expired.
//
// The wire exchange and the renewal wait are reached through the small
// seam helpers below so the run-loop state machine — the
// acquire→renew→rebind→re-acquire transitions and lease preservation —
// is unit-testable without real sockets or the 30 s T1 clamp.

// v4Exchange dispatches one DHCPv4 exchange through the test seam when
// set, else the real wire path.
func (m *Manager) v4Exchange(ctx context.Context, ifaceName string, mode dhcpExchangeMode, prev *Lease) (*Lease, error) {
	if m.doV4ExchangeForTest != nil {
		return m.doV4ExchangeForTest(ctx, ifaceName, mode, prev)
	}
	return m.doDHCPv4(ctx, ifaceName, mode, prev)
}

// v6Exchange dispatches one DHCPv6 exchange through the test seam when
// set, else the real wire path.
func (m *Manager) v6Exchange(ctx context.Context, ifaceName string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
	return m.v6ExchangeWithRA(ctx, ctx, ifaceName, mode, prev, prevPDs)
}

// v6ExchangeWithRA runs a DHCPv6 exchange bounded by exchangeCtx while
// performing best-effort post-Reply RA observation and cancellation checks
// against raCtx (#19284). Separating the two contexts ensures a tight T2
// renewCtx budget yields to REBIND when the granting server does not reply,
// without aborting the 2s RA window or discarding an already-received valid
// RENEW Reply when RA sampling crosses T2.
func (m *Manager) v6ExchangeWithRA(exchangeCtx, raCtx context.Context, ifaceName string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
	if raCtx == nil {
		raCtx = exchangeCtx
	}
	var (
		result *dhcpv6Result
		err    error
	)
	if m.doV6ExchangeForTest != nil {
		result, err = m.doV6ExchangeForTest(exchangeCtx, ifaceName, mode, prev, prevPDs)
	} else {
		result, err = m.doDHCPv6WithRA(exchangeCtx, raCtx, ifaceName, mode, prev, prevPDs)
	}
	if err != nil || result == nil || result.lease == nil {
		return result, err
	}
	if !result.raSampled {
		result.routers = m.observedRouterAdvertisements(raCtx, ifaceName)
		result.raSampled = true
	}
	if err := raCtx.Err(); err != nil {
		return nil, err
	}
	result.lease = applyIPv6RouterAdvertisements(prev, result.lease, result.routers, m.now())
	return result, nil
}

// after returns the renewal-wait channel, routed through the test seam
// when set so tests can fire T1/T2 instantly (the real waits are the RFC
// 50% T1 / 87.5% T2 schedule with no fixed floor, see renewalSchedule).
func (m *Manager) after(d time.Duration) <-chan time.Time {
	if m.afterForTest != nil {
		return m.afterForTest(d)
	}
	return time.After(d)
}

// now returns the current wall-clock time, routed through nowForTest when
// set (#19283).
func (m *Manager) now() time.Time {
	if m != nil && m.nowForTest != nil {
		return m.nowForTest()
	}
	return time.Now()
}

func (m *Manager) afterRA(d time.Duration) <-chan time.Time {
	if m.raAfterForTest != nil {
		return m.raAfterForTest(d)
	}
	return time.After(d)
}

// waitLinkLocal dispatches the DHCPv6 link-local wait through the test
// seam when set, else the real netlink poll.
func (m *Manager) waitLinkLocal(ctx context.Context, ifaceName string, timeout time.Duration) error {
	if m.waitLinkLocalForTest != nil {
		return m.waitLinkLocalForTest(ctx, ifaceName, timeout)
	}
	return m.waitForLinkLocal(ctx, ifaceName, timeout)
}

// buildV4RenewRequest builds an RFC 2131 §4.3.6 RENEWING/REBINDING
// DHCPREQUEST from the currently held lease: a DHCPREQUEST with ciaddr
// set to the held address, NO Requested-IP-Address option and NO
// Server-Identifier option (both MUST be absent in BOUND/RENEW/REBIND
// per RFC 2131 Table 5). The renew-vs-rebind distinction is the
// destination (see v4RenewDest), not the message contents, so a single
// builder serves both. mods carries per-interface options (e.g. the
// requested lease time).
func buildV4RenewRequest(hwaddr net.HardwareAddr, prev *Lease, mods []dhcpv4.Modifier) (*dhcpv4.DHCPv4, error) {
	ciaddr := net.IP(prev.Address.Addr().AsSlice())
	base := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
		dhcpv4.WithHwAddr(hwaddr),
		dhcpv4.WithClientIP(ciaddr),
		// Client owns the address and can receive a unicast reply.
		dhcpv4.WithBroadcast(false),
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainName,
			dhcpv4.OptionDomainNameServer,
		),
	}
	base = append(base, mods...)
	return dhcpv4.New(base...)
}

// v4RenewDest returns the unicast/broadcast destination for a renewal
// DHCPREQUEST: RENEW (T1) unicasts to the granting server's
// server-identifier; REBIND (T2) — or a renew with no recorded
// server-identifier — broadcasts.
func v4RenewDest(prev *Lease, rebind bool) *net.UDPAddr {
	if rebind || !prev.serverID.IsValid() {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: nclient4.ServerPort}
	}
	return &net.UDPAddr{IP: net.IP(prev.serverID.AsSlice()), Port: nclient4.ServerPort}
}

// buildV6RenewMessage builds an RFC 8415 §18.2.4 RENEW (rebind=false) or
// §18.2.5 REBIND (rebind=true) echoing the IA_NA address and IA_PD
// prefixes the client currently holds. RENEW includes the granting
// server's DUID (Server-Identifier) so only that server answers; REBIND
// omits it. Both are sent to All_DHCP_Relay_Agents_and_Servers (the
// client does not track the server's unicast address). IAIDs match the
// acquisition path: IA_NA uses the last 4 bytes of the MAC (as
// dhcpv6.NewSolicit does) and IA_PD uses {0,0,0,1} (as
// buildDHCPv6Modifiers does), so the server matches the existing binding.
//
// #15069 (A39-01): when ia-pd is configured (iaTypes contains "ia-pd")
// but no delegation is currently held — the initial acquisition
// answered NoPrefixAvail, a renewal refused/withdrew it, or the
// #14598 per-prefix expiry pruned it — the RENEW/REBIND must still
// carry an empty IA_PD (with the acquisition hint from pdHint when
// non-nil) so the server can grant a prefix on this cycle. Without
// it, an IA_NA-only RENEW renews the address forever and the missing
// delegation is never re-requested until the IA_NA itself expires
// or an operator runs request dhcp renew.
func buildV6RenewMessage(hwaddr net.HardwareAddr, prev *Lease, prevPDs []DelegatedPrefix, rebind bool, mods []dhcpv6.Modifier, iaTypes []string, pdHint *dhcpv6.OptIAPrefix) (*dhcpv6.Message, error) {
	msg, err := dhcpv6.NewMessage()
	if err != nil {
		return nil, err
	}
	if rebind {
		msg.MessageType = dhcpv6.MessageTypeRebind
	} else {
		msg.MessageType = dhcpv6.MessageTypeRenew
	}

	// Client identifier + ORO come from the per-interface modifiers.
	for _, mod := range mods {
		mod(msg)
	}
	msg.AddOption(dhcpv6.OptElapsedTime(0))

	// RENEW targets the original server; REBIND omits the server DUID.
	if !rebind && prev != nil && prev.v6ServerDUID != nil {
		dhcpv6.WithServerID(prev.v6ServerDUID)(msg)
	}

	// Echo the held IA_NA address.
	if prev != nil && prev.Address.IsValid() {
		var iaid [4]byte
		if l := len(hwaddr); l >= 4 {
			copy(iaid[:], hwaddr[l-4:l])
		}
		dhcpv6.WithIANA(dhcpv6.OptIAAddress{
			IPv6Addr:      net.IP(prev.Address.Addr().AsSlice()),
			ValidLifetime: prev.LeaseTime,
		})(msg)
		dhcpv6.WithIAID(iaid)(msg)
	}

	// Echo the held delegated prefixes (IA_PD), or, when none are
	// held but ia-pd is configured, re-request the delegation with an
	// empty IA_PD carrying the acquisition hint (#15069).
	if len(prevPDs) > 0 {
		prefixes := make([]*dhcpv6.OptIAPrefix, 0, len(prevPDs))
		for _, pd := range prevPDs {
			prefixes = append(prefixes, &dhcpv6.OptIAPrefix{
				PreferredLifetime: pd.PreferredLifetime,
				ValidLifetime:     pd.ValidLifetime,
				Prefix: &net.IPNet{
					IP:   net.IP(pd.Prefix.Addr().AsSlice()),
					Mask: net.CIDRMask(pd.Prefix.Bits(), 128),
				},
			})
		}
		dhcpv6.WithIAPD([4]byte{0, 0, 0, 1}, prefixes...)(msg)
	} else if v6WantsPD(iaTypes) {
		if pdHint != nil {
			dhcpv6.WithIAPD([4]byte{0, 0, 0, 1}, pdHint)(msg)
		} else {
			dhcpv6.WithIAPD([4]byte{0, 0, 0, 1})(msg)
		}
	}

	return msg, nil
}

// v6WantsPD reports whether the configured IA types include ia-pd
// (the same membership parse parseV6ReplyChecked applies), so the
// renew builder re-requests a missing delegation only when one was
// configured (#15069).
func v6WantsPD(iaTypes []string) bool {
	for _, t := range iaTypes {
		if t == "ia-pd" {
			return true
		}
	}
	return false
}
