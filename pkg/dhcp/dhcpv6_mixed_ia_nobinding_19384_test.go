package dhcp

// #19384 (residual of #15069): a mixed ia-na + ia-pd DHCPv6 client must
// re-establish a missing IA while the sibling IA keeps renewing:
//
//   - Leg A: when a RENEW/REBIND Reply renews IA_NA and returns IA_PD
//     StatusNoBinding (RFC 8415 §18.3.4 when a server has no binding or does
//     not create bindings on Renew), parseV6ReplyChecked must distinguish
//     StatusNoBinding from delegation refusal (StatusNoPrefixAvail), preserve
//     IA_NA, and drive a single bounded RFC 8415 §18.2.10.1 REQUEST to
//     re-establish IA_PD instead of looping empty IA_PD -> NoBinding forever.
//   - Leg B: when a mixed (or default ia-na) client holds IA_PD without an
//     IA_NA address, buildV6RenewMessage must include an empty IA_NA (mirroring
//     #15069's empty IA_PD) so an allocating server can grant IA_NA on
//     RENEW/REBIND and a non-allocating server's IA_NA StatusNoBinding drives
//     a bounded RFC 8415 §18.2.10.1 REQUEST to establish IA_NA while keeping
//     the renewed IA_PD intact.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

type fakeV6Clock19384 struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func newFakeV6Clock19384(t *testing.T, start time.Time) *fakeV6Clock19384 {
	t.Helper()
	c := &fakeV6Clock19384{now: start}
	restore := SetClockForTesting(c.Now)
	t.Cleanup(restore)
	return c
}

func (c *fakeV6Clock19384) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeV6Clock19384) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.now = c.now.Add(d)
	at := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- at
	return ch
}

func (c *fakeV6Clock19384) Waits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

func (c *fakeV6Clock19384) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func ianaWireAddrs19384(t *testing.T, msg *dhcpv6.Message) (addrs []netip.Addr, sawIANA bool, iaids [][4]byte) {
	t.Helper()
	decoded, err := dhcpv6.MessageFromBytes(msg.ToBytes())
	if err != nil {
		t.Fatalf("decode DHCPv6 message: %v", err)
	}
	for _, opt := range decoded.Options.Options {
		na, ok := opt.(*dhcpv6.OptIANA)
		if !ok {
			continue
		}
		sawIANA = true
		iaids = append(iaids, na.IaId)
		for _, a := range na.Options.Addresses() {
			if ip, ok := netip.AddrFromSlice(a.IPv6Addr); ok {
				addrs = append(addrs, ip)
			}
		}
	}
	return addrs, sawIANA, iaids
}

func makeV6Reply19384(t *testing.T, serverDUID dhcpv6.DUID, opts ...dhcpv6.Option) *dhcpv6.Message {
	t.Helper()
	msg, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	msg.MessageType = dhcpv6.MessageTypeReply
	if serverDUID != nil {
		msg.AddOption(dhcpv6.OptServerID(serverDUID))
	}
	for _, opt := range opts {
		if opt != nil {
			msg.AddOption(opt)
		}
	}
	return msg
}

func makeOptIANAAddr19384(iaid [4]byte, addr string, valid time.Duration) *dhcpv6.OptIANA {
	ia := &dhcpv6.OptIANA{IaId: iaid}
	ia.Options.Add(&dhcpv6.OptIAAddress{
		IPv6Addr:          net.ParseIP(addr),
		PreferredLifetime: valid / 2,
		ValidLifetime:     valid,
	})
	return ia
}

func makeOptIANAStatus19384(iaid [4]byte, code iana.StatusCode, msg string) *dhcpv6.OptIANA {
	ia := &dhcpv6.OptIANA{IaId: iaid}
	ia.Options.Add(&dhcpv6.OptStatusCode{StatusCode: code, StatusMessage: msg})
	return ia
}

func makeOptIAPDPrefix19384(prefix string, bits int, valid time.Duration) *dhcpv6.OptIAPD {
	ia := &dhcpv6.OptIAPD{IaId: v6IAPDIAID}
	ia.Options.Add(&dhcpv6.OptIAPrefix{
		PreferredLifetime: valid / 2,
		ValidLifetime:     valid,
		Prefix: &net.IPNet{
			IP:   net.ParseIP(prefix),
			Mask: net.CIDRMask(bits, 128),
		},
	})
	return ia
}

func makeOptIAPDStatus19384(code iana.StatusCode, msg string) *dhcpv6.OptIAPD {
	ia := &dhcpv6.OptIAPD{IaId: v6IAPDIAID}
	ia.Options.Add(&dhcpv6.OptStatusCode{StatusCode: code, StatusMessage: msg})
	return ia
}

// ---------------------------------------------------------------------------
// Leg A: Parse layer — IA_PD StatusNoBinding vs StatusNoPrefixAvail
// ---------------------------------------------------------------------------

func TestParseV6ReplyIAPDNoBindingMixed19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
	naID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
	mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}
	pdOnlyOpts := &DHCPv6Options{IATypes: []string{"ia-pd"}, RAIface: "lan0"}
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	heldNA := &Lease{
		Interface:    "wan0",
		Family:       AFInet6,
		Address:      netip.MustParsePrefix("2606:4700::50/128"),
		LeaseTime:    time.Hour,
		Obtained:     base.Add(-30 * time.Minute),
		v6ServerDUID: serverDUID,
	}

	t.Run("mixed IA_NA success + IA_PD NoBinding sets pdNoBinding without pdRefused", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		pdOpt := makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding")
		// Attach a stray IAPREFIX to pin #10858: non-Success IA_PD must ignore stray sub-options.
		pdOpt.Options.Add(&dhcpv6.OptIAPrefix{
			PreferredLifetime: time.Hour,
			ValidLifetime:     time.Hour,
			Prefix:            &net.IPNet{IP: net.ParseIP("2606:4700:dead::"), Mask: net.CIDRMask(48, 128)},
		})
		reply := makeV6Reply19384(t, serverDUID, makeOptIANAAddr19384(naID, "2606:4700::50", time.Hour), pdOpt)

		res, err := m.parseV6ReplyChecked(context.Background(), "wan0", reply, mixedOpts, &naID, &v6IAPDIAID, heldNA)
		if err != nil {
			t.Fatalf("parseV6ReplyChecked: unexpected err = %v", err)
		}
		if res.pdRefused {
			t.Fatal("pdRefused = true for IA_PD StatusNoBinding, want false (must distinguish NoBinding from refusal)")
		}
		if !res.pdNoBinding {
			t.Fatal("pdNoBinding = false, want true for IA_PD StatusNoBinding on RENEW/REBIND")
		}
		if len(res.prefixes) != 0 {
			t.Fatalf("prefixes = %+v, want empty (stray IAPREFIX in NoBinding IA_PD must be ignored)", res.prefixes)
		}
		if len(res.withdrawnPDs) != 0 {
			t.Fatalf("withdrawnPDs = %+v, want empty (NoBinding must not emit refusal withdrawal marker)", res.withdrawnPDs)
		}
		if res.lease == nil || res.lease.Address != netip.MustParsePrefix("2606:4700::50/128") {
			t.Fatalf("lease = %+v, want renewed 2606:4700::50/128", res.lease)
		}
	})

	t.Run("control: mixed IA_NA success + IA_PD NoPrefixAvail still sets pdRefused without pdNoBinding", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		reply := makeV6Reply19384(t, serverDUID,
			makeOptIANAAddr19384(naID, "2606:4700::50", time.Hour),
			makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
		)
		res, err := m.parseV6ReplyChecked(context.Background(), "wan0", reply, mixedOpts, &naID, &v6IAPDIAID, heldNA)
		if err != nil {
			t.Fatalf("parseV6ReplyChecked: unexpected err = %v", err)
		}
		if !res.pdRefused {
			t.Fatal("pdRefused = false, want true for StatusNoPrefixAvail")
		}
		if res.pdNoBinding {
			t.Fatal("pdNoBinding = true, want false for StatusNoPrefixAvail")
		}
		if len(res.withdrawnPDs) == 0 {
			t.Fatal("withdrawnPDs empty, want refusal withdrawal signal")
		}
	})

	t.Run("PD-only IA_PD NoBinding returns errV6NoBinding while NoPrefixAvail returns errV6PDRefused", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		heldPDOnly := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: base, v6ServerDUID: serverDUID}

		noBindReply := makeV6Reply19384(t, serverDUID, makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"))
		_, err := m.parseV6ReplyChecked(context.Background(), "wan0", noBindReply, pdOnlyOpts, &naID, &v6IAPDIAID, heldPDOnly)
		if !errors.Is(err, errV6NoBinding) {
			t.Fatalf("PD-only NoBinding err = %v, want errV6NoBinding", err)
		}

		refuseReply := makeV6Reply19384(t, serverDUID, makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"))
		_, err = m.parseV6ReplyChecked(context.Background(), "wan0", refuseReply, pdOnlyOpts, &naID, &v6IAPDIAID, heldPDOnly)
		if !errors.Is(err, errV6PDRefused) {
			t.Fatalf("PD-only NoPrefixAvail err = %v, want errV6PDRefused", err)
		}
	})

	t.Run("control: acquisition (prev==nil) with IA_PD NoBinding fails closed with generic error", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		noBindReply := makeV6Reply19384(t, serverDUID, makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"))
		_, err := m.parseV6ReplyChecked(context.Background(), "wan0", noBindReply, pdOnlyOpts, &naID, &v6IAPDIAID, nil)
		if err == nil || errors.Is(err, errV6NoBinding) || errors.Is(err, errV6PDRefused) {
			t.Fatalf("acquisition IA_PD NoBinding err = %v, want generic fail-closed error", err)
		}
	})

	t.Run("control: IA_NA valid-lifetime 0 still fires errV6AddrInvalidated with IA_PD NoBinding", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		reply := makeV6Reply19384(t, serverDUID,
			makeOptIANAAddr19384(naID, "2606:4700::50", 0),
			makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
		)
		_, err := m.parseV6ReplyChecked(context.Background(), "wan0", reply, mixedOpts, &naID, &v6IAPDIAID, heldNA)
		if !errors.Is(err, errV6AddrInvalidated) {
			t.Fatalf("IA_NA valid-lifetime 0 + IA_PD NoBinding err = %v, want errV6AddrInvalidated", err)
		}
	})
}

// ---------------------------------------------------------------------------
// Leg B: Parse layer — IA_NA StatusNoBinding with missing vs held IA_NA
// ---------------------------------------------------------------------------

func TestParseV6ReplyIANANoBindingMissingNA19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
	naID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
	mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("address-less held lease + IA_NA NoBinding + live IA_PD returns partial success with naNoBinding", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		heldPDOnly := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: base, v6ServerDUID: serverDUID}
		reply := makeV6Reply19384(t, serverDUID,
			makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour),
		)

		res, err := m.parseV6ReplyChecked(context.Background(), "wan0", reply, mixedOpts, &naID, &v6IAPDIAID, heldPDOnly)
		if err != nil {
			t.Fatalf("parseV6ReplyChecked: unexpected err = %v", err)
		}
		if !res.naNoBinding {
			t.Fatal("naNoBinding = false, want true for missing-IA_NA StatusNoBinding with live IA_PD")
		}
		if res.pdNoBinding || res.pdRefused {
			t.Fatalf("pdNoBinding=%v pdRefused=%v, want false/false", res.pdNoBinding, res.pdRefused)
		}
		if res.lease == nil || res.lease.Address.IsValid() {
			t.Fatalf("lease = %+v, want address-less PD-timed lease", res.lease)
		}
		if !sameDUID(res.lease.v6ServerDUID, serverDUID) {
			t.Fatalf("v6ServerDUID = %v, want %v", res.lease.v6ServerDUID, serverDUID)
		}
		if len(res.prefixes) != 1 || res.prefixes[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
			t.Fatalf("prefixes = %+v, want [2606:4700:1000::/48]", res.prefixes)
		}
	})

	t.Run("control (#15071): held IA_NA address + IA_NA NoBinding + live IA_PD still returns errV6NoBinding", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		heldWithNA := &Lease{
			Interface:    "wan0",
			Family:       AFInet6,
			Address:      netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime:    time.Hour,
			Obtained:     base,
			v6ServerDUID: serverDUID,
		}
		reply := makeV6Reply19384(t, serverDUID,
			makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour),
		)
		_, err := m.parseV6ReplyChecked(context.Background(), "wan0", reply, mixedOpts, &naID, &v6IAPDIAID, heldWithNA)
		if !errors.Is(err, errV6NoBinding) {
			t.Fatalf("held-IA_NA NoBinding err = %v, want errV6NoBinding (#15071)", err)
		}
	})

	t.Run("control: address-less held lease + IA_NA NoAddrsAvail + live IA_PD does not set naNoBinding", func(t *testing.T) {
		m := &Manager{nowForTest: func() time.Time { return base }}
		heldPDOnly := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: base, v6ServerDUID: serverDUID}
		reply := makeV6Reply19384(t, serverDUID,
			makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour),
		)
		res, err := m.parseV6ReplyChecked(context.Background(), "wan0", reply, mixedOpts, &naID, &v6IAPDIAID, heldPDOnly)
		if err != nil {
			t.Fatalf("parseV6ReplyChecked: unexpected err = %v", err)
		}
		if res.naNoBinding {
			t.Fatal("naNoBinding = true for StatusNoAddrsAvail, want false")
		}
		if len(res.prefixes) != 1 {
			t.Fatalf("prefixes = %+v, want 1 live PD", res.prefixes)
		}
	})
}

// ---------------------------------------------------------------------------
// Wire builders & matchers: Leg B empty IA_NA in RENEW/REBIND + REQUEST
// ---------------------------------------------------------------------------

func TestBuildV6RenewMessageReRequestsMissingIANA19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0x00, 0x00, 0x0a, 0x0b, 0x0c}
	wantIAID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x77}}
	clientDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: hw}
	prevNoNA := &Lease{
		Interface:    "wan0",
		Family:       AFInet6,
		LeaseTime:    time.Hour,
		Obtained:     time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		v6ServerDUID: serverDUID,
	}
	heldPD := []DelegatedPrefix{{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:1000::/48"),
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
	}}

	for _, tc := range []struct {
		name    string
		iaTypes []string
		wantNA  bool
	}{
		{name: "mixed ia-na + ia-pd includes empty IA_NA", iaTypes: []string{"ia-na", "ia-pd"}, wantNA: true},
		{name: "default empty iaTypes includes empty IA_NA", iaTypes: nil, wantNA: true},
		{name: "ia-na only includes empty IA_NA", iaTypes: []string{"ia-na"}, wantNA: true},
		{name: "control: ia-pd only omits IA_NA", iaTypes: []string{"ia-pd"}, wantNA: false},
	} {
		for _, rebind := range []bool{false, true} {
			modeName := "renew"
			if rebind {
				modeName = "rebind"
			}
			t.Run(tc.name+"/"+modeName, func(t *testing.T) {
				msg, err := buildV6RenewMessage(hw, prevNoNA, heldPD, rebind, []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}, tc.iaTypes, nil)
				if err != nil {
					t.Fatalf("buildV6RenewMessage: %v", err)
				}
				addrs, sawIANA, iaids := ianaWireAddrs19384(t, msg)
				if sawIANA != tc.wantNA {
					t.Fatalf("sawIANA = %v, want %v (iaTypes=%v rebind=%v)", sawIANA, tc.wantNA, tc.iaTypes, rebind)
				}
				if tc.wantNA {
					if len(addrs) != 0 {
						t.Fatalf("empty IA_NA carried unexpected addresses %v", addrs)
					}
					if len(iaids) != 1 || iaids[0] != wantIAID {
						t.Fatalf("IA_NA IAIDs = %x, want [%x]", iaids, wantIAID)
					}
				}
				// Held IA_PD must still be echoed untouched.
				lens, sawIAPD := iapdWirePrefixLens(t, msg)
				if !sawIAPD || len(lens) != 1 || lens[0] != 48 {
					t.Fatalf("IA_PD = (saw=%v lens=%v), want held /48 echoed", sawIAPD, lens)
				}
			})
		}
	}

	t.Run("REBIND matcher accepts partner allocation for empty IA_NA and rejects non-granting NoBinding", func(t *testing.T) {
		partnerDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x88}}
		req, err := buildV6RenewMessage(hw, prevNoNA, heldPD, true,
			[]dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}, []string{"ia-na", "ia-pd"}, nil)
		if err != nil {
			t.Fatalf("buildV6RenewMessage: %v", err)
		}

		// Partner extends held PD and grants a fresh IA_NA for the empty IA_NA -> accepted.
		partnerAlloc := makeV6Reply19384(t, partnerDUID,
			dhcpv6.OptClientID(clientDUID),
			makeOptIANAAddr19384(wantIAID, "2606:4700::60", time.Hour),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour),
		)
		partnerAlloc.TransactionID = req.TransactionID
		mgr := &Manager{}
		if !v6RenewMatcher(mgr, req, prevNoNA, true)(partnerAlloc) {
			t.Fatal("partner REBIND reply allocating missing IA_NA while extending held IA_PD was rejected")
		}
		if got := mgr.RenewalBindingStats().DHCPv6TeardownRejects; got != 0 {
			t.Fatalf("teardown rejects = %d, want 0", got)
		}

		// Non-granting server returning IA_NA NoBinding -> rejected as teardown.
		attackerNoBind := makeV6Reply19384(t, partnerDUID,
			dhcpv6.OptClientID(clientDUID),
			makeOptIANAStatus19384(wantIAID, iana.StatusNoBinding, "no binding"),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour),
		)
		attackerNoBind.TransactionID = req.TransactionID
		if v6RenewMatcher(mgr, req, prevNoNA, true)(attackerNoBind) {
			t.Fatal("non-granting REBIND reply with IA_NA StatusNoBinding was accepted")
		}
		if got := mgr.RenewalBindingStats().DHCPv6TeardownRejects; got != 1 {
			t.Fatalf("teardown rejects = %d, want 1", got)
		}

		// Granting server returning IA_NA NoBinding + extending held PD -> accepted.
		grantingNoBind := makeV6Reply19384(t, serverDUID,
			dhcpv6.OptClientID(clientDUID),
			makeOptIANAStatus19384(wantIAID, iana.StatusNoBinding, "no binding"),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour),
		)
		grantingNoBind.TransactionID = req.TransactionID
		if !v6RenewMatcher(mgr, req, prevNoNA, true)(grantingNoBind) {
			t.Fatal("granting-server REBIND reply with IA_NA StatusNoBinding + live IA_PD was rejected")
		}
	})
}

func TestBuildV6RequestMessageAndMatcher19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0x00, 0x00, 0x0a, 0x0b, 0x0c}
	wantNAID := v6IANAIAID(hw)
	clientDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: hw}
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x77}}
	otherDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x88}}
	prev := &Lease{Interface: "wan0", Family: AFInet6, v6ServerDUID: serverDUID}
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}

	t.Run("Leg A REQUEST carries ServerID + IA_PD hint only", func(t *testing.T) {
		msg, err := buildV6RequestMessage(hw, prev, false, true, mods, hint56)
		if err != nil {
			t.Fatalf("buildV6RequestMessage(PD): %v", err)
		}
		if msg.MessageType != dhcpv6.MessageTypeRequest {
			t.Fatalf("type = %s, want REQUEST", msg.MessageType)
		}
		if !sameDUID(msg.Options.ServerID(), serverDUID) {
			t.Fatalf("ServerID = %v, want %v", msg.Options.ServerID(), serverDUID)
		}
		if _, sawNA, _ := ianaWireAddrs19384(t, msg); sawNA {
			t.Fatal("Leg A REQUEST unexpectedly included IA_NA")
		}
		lens, sawPD := iapdWirePrefixLens(t, msg)
		if !sawPD || len(lens) != 1 || lens[0] != 56 {
			t.Fatalf("Leg A REQUEST IA_PD = (saw=%v lens=%v), want /56 hint", sawPD, lens)
		}
	})

	t.Run("Leg B REQUEST carries ServerID + empty IA_NA only", func(t *testing.T) {
		msg, err := buildV6RequestMessage(hw, prev, true, false, mods, hint56)
		if err != nil {
			t.Fatalf("buildV6RequestMessage(NA): %v", err)
		}
		if msg.MessageType != dhcpv6.MessageTypeRequest {
			t.Fatalf("type = %s, want REQUEST", msg.MessageType)
		}
		if !sameDUID(msg.Options.ServerID(), serverDUID) {
			t.Fatalf("ServerID = %v, want %v", msg.Options.ServerID(), serverDUID)
		}
		addrs, sawNA, iaids := ianaWireAddrs19384(t, msg)
		if !sawNA || len(addrs) != 0 || len(iaids) != 1 || iaids[0] != wantNAID {
			t.Fatalf("Leg B REQUEST IA_NA = (saw=%v addrs=%v iaids=%x), want empty IAID %x", sawNA, addrs, iaids, wantNAID)
		}
		if _, sawPD := iapdWirePrefixLens(t, msg); sawPD {
			t.Fatal("Leg B REQUEST unexpectedly included IA_PD")
		}
	})

	t.Run("missing ServerID or no IA fails closed", func(t *testing.T) {
		if _, err := buildV6RequestMessage(hw, &Lease{}, false, true, mods, nil); err == nil {
			t.Fatal("expected error without server DUID")
		}
		if _, err := buildV6RequestMessage(hw, prev, false, false, mods, nil); err == nil {
			t.Fatal("expected error with neither IA requested")
		}
	})

	t.Run("v6RequestMatcher pins target server, client DUID, XID, and accepts refusal", func(t *testing.T) {
		req, err := buildV6RequestMessage(hw, prev, false, true, mods, nil)
		if err != nil {
			t.Fatal(err)
		}
		matcher := v6RequestMatcher(req, serverDUID)

		okReply := makeV6Reply19384(t, serverDUID, dhcpv6.OptClientID(clientDUID), makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour))
		okReply.TransactionID = req.TransactionID
		if !matcher(okReply) {
			t.Fatal("target-server Success Reply rejected")
		}

		refusal := makeV6Reply19384(t, serverDUID, dhcpv6.OptClientID(clientDUID), makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"))
		refusal.TransactionID = req.TransactionID
		if !matcher(refusal) {
			t.Fatal("target-server NoPrefixAvail Reply rejected (would stall retransmitting Request)")
		}

		wrongServer := makeV6Reply19384(t, otherDUID, dhcpv6.OptClientID(clientDUID), makeOptIAPDPrefix19384("2606:4700:1000::", 48, time.Hour))
		wrongServer.TransactionID = req.TransactionID
		if matcher(wrongServer) {
			t.Fatal("wrong-server Reply accepted")
		}

		wrongType := makeV6Reply19384(t, serverDUID, dhcpv6.OptClientID(clientDUID))
		wrongType.MessageType = dhcpv6.MessageTypeAdvertise
		wrongType.TransactionID = req.TransactionID
		if matcher(wrongType) {
			t.Fatal("Advertise accepted by REQUEST matcher")
		}
	})

	t.Run("v6RequestTargets and scopedV6OptionsForRequest", func(t *testing.T) {
		na, pd := v6RequestTargets([]string{"ia-na", "ia-pd"},
			&Lease{Address: netip.MustParsePrefix("2606:4700::50/128")}, nil)
		if na || !pd {
			t.Fatalf("Leg A targets = (na=%v, pd=%v), want (false, true)", na, pd)
		}
		na, pd = v6RequestTargets([]string{"ia-na", "ia-pd"},
			&Lease{}, []DelegatedPrefix{{Prefix: netip.MustParsePrefix("2606:4700:1000::/48")}})
		if !na || pd {
			t.Fatalf("Leg B targets = (na=%v, pd=%v), want (true, false)", na, pd)
		}
		orig := &DHCPv6Options{
			IATypes:        []string{"ia-na", "ia-pd"},
			RAIface:        "lan0",
			PinnedPrefixes: []string{"fd00:1234::/48"},
		}
		scoped := scopedV6OptionsForRequest(orig, false, true)
		if len(scoped.IATypes) != 1 || scoped.IATypes[0] != "ia-pd" || scoped.RAIface != "lan0" || len(scoped.PinnedPrefixes) != 1 {
			t.Fatalf("scoped opts = %+v, want ia-pd with preserved RAIface and PinnedPrefixes", scoped)
		}
	})
}

// ---------------------------------------------------------------------------
// Leg A: Run-loop tests (RENEW, REBIND, replacement, bounded failure, control)
// ---------------------------------------------------------------------------

func TestRunDHCPv6MixedIAPDNoBindingReestablishesViaRequest19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
	naID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
	mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}

	for _, rebind := range []bool{false, true} {
		name := "T1_RENEW"
		if rebind {
			name = "T2_REBIND"
		}
		t.Run(name, func(t *testing.T) {
			clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var removedAddrs []*Lease
			m := &Manager{
				leases:               map[clientKey]*Lease{},
				delegatedPDs:         map[string][]DelegatedPrefix{},
				deprecatedPDs:        map[string][]deprecatedPD{},
				v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
				nowForTest:           clk.Now,
				afterForTest:         clk.After,
				waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
				removeAddressForTest: func(_ string, lease *Lease) { removedAddrs = append(removedAddrs, lease) },
			}

			var modes []dhcpExchangeMode
			var reqPrevPDs []DelegatedPrefix
			var nextCyclePDs []DelegatedPrefix
			var nextCycleLease *Lease
			var removedBeforeCancel int
			m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
				modes = append(modes, mode)
				switch len(modes) {
				case 1: // Acquire: IA_NA granted, IA_PD boot-time NoPrefixAvail
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
						makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
				case 2:
					if rebind {
						// T1 RENEW fails transiently so loop advances to T2 REBIND.
						return nil, fmt.Errorf("transient T1 failure")
					}
					// T1 RENEW: IA_NA renewed, IA_PD returns StatusNoBinding.
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
						makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
				case 3:
					if rebind {
						// T2 REBIND: IA_NA renewed, IA_PD returns StatusNoBinding.
						reply := makeV6Reply19384(t, serverDUID,
							makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
							makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
						)
						return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
					}
					// RFC 8415 §18.2.10.1 REQUEST for IA_PD.
					reqPrevPDs = append([]DelegatedPrefix(nil), prevPDs...)
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
				case 4:
					if rebind {
						// RFC 8415 §18.2.10.1 REQUEST for IA_PD after T2 REBIND NoBinding.
						reqPrevPDs = append([]DelegatedPrefix(nil), prevPDs...)
						reply := makeV6Reply19384(t, serverDUID,
							makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
						)
						return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
					}
					nextCyclePDs = append([]DelegatedPrefix(nil), prevPDs...)
					nextCycleLease = m.LeaseFor("wan0", AFInet6)
					removedBeforeCancel = len(removedAddrs)
					cancel()
					return nil, context.Canceled
				default:
					nextCyclePDs = append([]DelegatedPrefix(nil), prevPDs...)
					nextCycleLease = m.LeaseFor("wan0", AFInet6)
					removedBeforeCancel = len(removedAddrs)
					cancel()
					return nil, context.Canceled
				}
			}

			done := make(chan struct{})
			go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				cancel()
				t.Fatal("runDHCPv6 did not terminate")
			}
			defer disarmRecompile(m)

			wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRequest, exchangeRenew}
			if rebind {
				wantModes = []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRebind, exchangeRequest, exchangeRenew}
			}
			if len(modes) != len(wantModes) {
				t.Fatalf("modes = %v, want %v", modes, wantModes)
			}
			for i, w := range wantModes {
				if modes[i] != w {
					t.Fatalf("modes[%d] = %s, want %s (all=%v)", i, modes[i], w, modes)
				}
			}
			if len(reqPrevPDs) != 0 {
				t.Errorf("REQUEST prevPDs = %+v, want empty", reqPrevPDs)
			}
			if len(nextCyclePDs) != 1 || nextCyclePDs[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
				t.Fatalf("next RENEW prevPDs = %+v, want re-established [2606:4700:1000::/48]", nextCyclePDs)
			}
			if nextCycleLease == nil || nextCycleLease.Address != netip.MustParsePrefix("2606:4700::50/128") {
				t.Fatalf("lease at next RENEW = %+v, want preserved 2606:4700::50/128", nextCycleLease)
			}
			if removedBeforeCancel != 0 {
				t.Errorf("IA_NA address removed %d times before cancel, want 0 (live IA_NA must stay intact)", removedBeforeCancel)
			}
		})
	}

	t.Run("held PD lost on server is replaced by REQUEST and old PD deprecated", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var liveAtNext []DelegatedPrefix
		var depAtNext []PDRAMapping
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1: // Acquire IA_NA + PD1
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 200*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1 RENEW: IA_NA renewed, IA_PD NoBinding (server rebooted / lost PD1)
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3: // REQUEST grants replacement PD2 with shorter T1 (50s) so PD1's 100s remaining deprecation is still active at next T1
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIAPDPrefix19384("2606:4700:2000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
			default:
				liveAtNext = m.DelegatedPrefixes()
				depAtNext = m.DeprecatedDelegatedPrefixesForRA()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		if len(liveAtNext) != 1 || liveAtNext[0].Prefix != netip.MustParsePrefix("2606:4700:2000::/48") {
			t.Fatalf("live PDs = %+v, want only replacement [2606:4700:2000::/48]", liveAtNext)
		}
		if len(depAtNext) != 1 || depAtNext[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
			t.Fatalf("deprecated PDs = %+v, want old [2606:4700:1000::/48] deprecated (#19266)", depAtNext)
		}
	})

	t.Run("bounded: persistent NoBinding or refusal on REQUEST never busy-spins", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1: // Acquire: IA_NA only
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1 RENEW: IA_NA renewed, IA_PD NoBinding
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3: // Misbehaving server answers REQUEST with NoBinding too
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
			default: // Must wait a full T1 (50s) before next RENEW, not spin REQUESTs.
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRequest, exchangeRenew}
		if len(modes) != len(wantModes) {
			t.Fatalf("modes = %v, want %v (exactly one bounded REQUEST per RENEW cycle)", modes, wantModes)
		}
		for i, w := range wantModes {
			if modes[i] != w {
				t.Fatalf("modes[%d] = %s, want %s", i, modes[i], w)
			}
		}
		timerWaits := clk.Waits()
		if len(timerWaits) < 2 || timerWaits[1] != 50*time.Second {
			t.Fatalf("timerWaits = %v, want 50s T1 wait after failed REQUEST (no busy-spin)", timerWaits)
		}
	})

	t.Run("held PD cleared immediately if follow-up REQUEST returns NoPrefixAvail", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var pdsAfterRefusal []DelegatedPrefix
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
			default:
				pdsAfterRefusal = m.DelegatedPrefixes()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		if len(pdsAfterRefusal) != 0 {
			t.Fatalf("DelegatedPrefixes after REQUEST NoPrefixAvail = %+v, want empty", pdsAfterRefusal)
		}
	})

	t.Run("control: IA_PD StatusNoPrefixAvail on RENEW withdraws PDs without sending REQUEST", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var pdsAtNext []DelegatedPrefix
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			default:
				pdsAtNext = m.DelegatedPrefixes()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRenew}
		if len(modes) != len(wantModes) {
			t.Fatalf("modes = %v, want %v (NoPrefixAvail must not send REQUEST)", modes, wantModes)
		}
		for i, w := range wantModes {
			if modes[i] != w {
				t.Fatalf("modes[%d] = %s, want %s", i, modes[i], w)
			}
		}
		if len(pdsAtNext) != 0 {
			t.Fatalf("DelegatedPrefixes after NoPrefixAvail = %+v, want empty", pdsAtNext)
		}
	})
}

// ---------------------------------------------------------------------------
// Leg B: Run-loop tests (allocate on RENEW, REQUEST on NoBinding, REBIND, bounded)
// ---------------------------------------------------------------------------

func TestRunDHCPv6MissingIANAReestablished19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
	naID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
	mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}

	t.Run("server allocates missing IA_NA directly on RENEW", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var firstRenewMsg *dhcpv6.Message
		var nextPrev *Lease
		var nextPDs []DelegatedPrefix
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1: // Acquire: IA_NA NoAddrsAvail, IA_PD granted
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1 RENEW: verify buildV6RenewMessage carries empty IA_NA, then server allocates IA_NA + renews PD
				var err error
				firstRenewMsg, err = buildV6RenewMessage(hw, prev, prevPDs, false, nil, mixedOpts.IATypes, nil)
				if err != nil {
					return nil, err
				}
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			default:
				nextPrev = prev
				nextPDs = append([]DelegatedPrefix(nil), prevPDs...)
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		if firstRenewMsg == nil {
			t.Fatal("first RENEW message was not built")
		}
		addrs, sawNA, _ := ianaWireAddrs19384(t, firstRenewMsg)
		if !sawNA || len(addrs) != 0 {
			t.Fatalf("first RENEW IA_NA = (saw=%v addrs=%v), want empty IA_NA", sawNA, addrs)
		}
		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRenew}
		if len(modes) != len(wantModes) {
			t.Fatalf("modes = %v, want %v", modes, wantModes)
		}
		if nextPrev == nil || nextPrev.Address != netip.MustParsePrefix("2606:4700::50/128") {
			t.Fatalf("next RENEW prev lease = %+v, want acquired 2606:4700::50/128", nextPrev)
		}
		if len(nextPDs) != 1 || nextPDs[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
			t.Fatalf("next RENEW prevPDs = %+v, want preserved [2606:4700:1000::/48]", nextPDs)
		}
	})

	for _, rebind := range []bool{false, true} {
		name := "T1_RENEW_NoBinding_sends_REQUEST"
		if rebind {
			name = "T2_REBIND_NoBinding_sends_REQUEST"
		}
		t.Run(name, func(t *testing.T) {
			clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			dnsAddr := netip.MustParseAddr("2606:4700:4700::1111")
			m := &Manager{
				leases:               map[clientKey]*Lease{},
				delegatedPDs:         map[string][]DelegatedPrefix{},
				deprecatedPDs:        map[string][]deprecatedPD{},
				v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
				nowForTest:           clk.Now,
				afterForTest:         clk.After,
				waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
			}

			var modes []dhcpExchangeMode
			var reqPrev *Lease
			var reqPrevPDs []DelegatedPrefix
			var nextLease *Lease
			var nextPDs []DelegatedPrefix
			m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
				modes = append(modes, mode)
				switch len(modes) {
				case 1: // Acquire: IA_PD only + DNS
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
						makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
						dhcpv6.OptDNS(net.ParseIP(dnsAddr.String())),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
				case 2:
					if rebind {
						return nil, fmt.Errorf("transient T1 failure")
					}
					// T1 RENEW: IA_NA StatusNoBinding, IA_PD renewed + DNS
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
						makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
						dhcpv6.OptDNS(net.ParseIP(dnsAddr.String())),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
				case 3:
					if rebind {
						// T2 REBIND: IA_NA StatusNoBinding, IA_PD renewed + DNS
						reply := makeV6Reply19384(t, serverDUID,
							makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
							makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
							dhcpv6.OptDNS(net.ParseIP(dnsAddr.String())),
						)
						return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
					}
					reqPrev = prev
					reqPrevPDs = append([]DelegatedPrefix(nil), prevPDs...)
					// Server grants IA_NA on REQUEST (without repeating DNS, to verify merge preserves DNS).
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, true, false), &naID, &v6IAPDIAID, nil)
				case 4:
					if rebind {
						reqPrev = prev
						reqPrevPDs = append([]DelegatedPrefix(nil), prevPDs...)
						reply := makeV6Reply19384(t, serverDUID,
							makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
						)
						return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, true, false), &naID, &v6IAPDIAID, nil)
					}
					nextLease = m.LeaseFor("wan0", AFInet6)
					nextPDs = append([]DelegatedPrefix(nil), prevPDs...)
					cancel()
					return nil, context.Canceled
				default:
					nextLease = m.LeaseFor("wan0", AFInet6)
					nextPDs = append([]DelegatedPrefix(nil), prevPDs...)
					cancel()
					return nil, context.Canceled
				}
			}

			done := make(chan struct{})
			go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				cancel()
				t.Fatal("runDHCPv6 did not terminate")
			}
			defer disarmRecompile(m)

			wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRequest, exchangeRenew}
			if rebind {
				wantModes = []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRebind, exchangeRequest, exchangeRenew}
			}
			if len(modes) != len(wantModes) {
				t.Fatalf("modes = %v, want %v", modes, wantModes)
			}
			for i, w := range wantModes {
				if modes[i] != w {
					t.Fatalf("modes[%d] = %s, want %s", i, modes[i], w)
				}
			}
			if reqPrev == nil || reqPrev.Address.IsValid() || len(reqPrevPDs) != 1 {
				t.Fatalf("REQUEST inputs = (prev=%+v prevPDs=%+v), want address-less prev + 1 live PD", reqPrev, reqPrevPDs)
			}
			if nextLease == nil || nextLease.Address != netip.MustParsePrefix("2606:4700::50/128") {
				t.Fatalf("committed lease at next RENEW = %+v, want 2606:4700::50/128", nextLease)
			}
			if len(nextLease.DNS) != 1 || nextLease.DNS[0] != dnsAddr {
				t.Fatalf("committed DNS = %v, want preserved [%s]", nextLease.DNS, dnsAddr)
			}
			if len(nextPDs) != 1 || nextPDs[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
				t.Fatalf("next RENEW prevPDs = %+v, want preserved [2606:4700:1000::/48]", nextPDs)
			}
		})
	}

	t.Run("bounded: failed IA_NA REQUEST keeps renewed IA_PD intact without busy-spin", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var pdsAtNext []DelegatedPrefix
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "still no addresses"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, true, false), &naID, &v6IAPDIAID, nil)
			default:
				pdsAtNext = append([]DelegatedPrefix(nil), prevPDs...)
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRequest, exchangeRenew}
		if len(modes) != len(wantModes) {
			t.Fatalf("modes = %v, want %v", modes, wantModes)
		}
		timerWaits := clk.Waits()
		if len(timerWaits) < 2 || timerWaits[1] != 50*time.Second {
			t.Fatalf("timerWaits = %v, want 50s T1 wait after failed REQUEST (no busy-spin)", timerWaits)
		}
		if len(pdsAtNext) != 1 || pdsAtNext[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
			t.Fatalf("renewed PD lost after failed IA_NA REQUEST: %+v", pdsAtNext)
		}
	})
}

// ---------------------------------------------------------------------------
// R2 regressions: PD teardown precedence over IA_NA NoBinding, RA expiry
// pruning during mergeV6RequestedIANA, v6ExchangeWithRA parity, shorter-T1
// rescheduling, Leg A lease-expiry boundary guard, and mid-REQUEST cancel.
// ---------------------------------------------------------------------------

func TestParseAndRunIANANoBindingWithExplicitPDTeardown19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
	naID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
	mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}

	t.Run("address-less mixed IA_NA NoBinding + IA_PD NoPrefixAvail returns errV6PDRefused and clears PDs", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Now().Truncate(time.Second))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		// Parse check directly: must return errV6PDRefused, NOT errV6NoBinding.
		heldNoNA := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: 100 * time.Second, Obtained: clk.Now(), v6ServerDUID: serverDUID}
		refuseReply := makeV6Reply19384(t, serverDUID,
			makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
			makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
		)
		if _, err := m.parseV6ReplyChecked(context.Background(), "wan0", refuseReply, mixedOpts, &naID, &v6IAPDIAID, heldNoNA); !errors.Is(err, errV6PDRefused) {
			t.Fatalf("parse(IA_NA NoBinding + IA_PD NoPrefixAvail) err = %v, want errV6PDRefused (#15224)", err)
		}

		var modes []dhcpExchangeMode
		var liveAtReacquire []DelegatedPrefix
		var depAtReacquire []PDRAMapping
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 200*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2:
				return m.parseV6ReplyChecked(exCtx, iface, refuseReply, mixedOpts, &naID, &v6IAPDIAID, prev)
			default:
				liveAtReacquire = m.DelegatedPrefixes()
				depAtReacquire = m.DeprecatedDelegatedPrefixesForRA()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeAcquire}
		if len(modes) != len(wantModes) || modes[2] != exchangeAcquire {
			t.Fatalf("modes = %v, want %v", modes, wantModes)
		}
		if len(liveAtReacquire) != 0 {
			t.Fatalf("live PDs after IA_NA NoBinding + IA_PD NoPrefixAvail = %+v, want empty", liveAtReacquire)
		}
		if len(depAtReacquire) != 1 || depAtReacquire[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
			t.Fatalf("deprecated PDs = %+v, want [2606:4700:1000::/48] deprecated (#19266)", depAtReacquire)
		}
	})

	t.Run("address-less mixed IA_NA NoBinding + IA_PD ValidLifetime=0 returns v6PDWithdrawnError and withdraws PDs", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Now().Truncate(time.Second))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		heldNoNA := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: 200 * time.Second, Obtained: clk.Now(), v6ServerDUID: serverDUID}
		withdrawReply := makeV6Reply19384(t, serverDUID,
			makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
			makeOptIAPDPrefix19384("2606:4700:1000::", 48, 0),
		)
		var pdWithdrawn *v6PDWithdrawnError
		_, err := m.parseV6ReplyChecked(context.Background(), "wan0", withdrawReply, mixedOpts, &naID, &v6IAPDIAID, heldNoNA)
		if !errors.As(err, &pdWithdrawn) || len(pdWithdrawn.withdrawn) != 1 {
			t.Fatalf("parse(IA_NA NoBinding + IA_PD ValidLifetime=0) err = %v, want *v6PDWithdrawnError (#19266)", err)
		}

		var modes []dhcpExchangeMode
		var liveAtReacquire []DelegatedPrefix
		var depAtReacquire []PDRAMapping
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 200*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2:
				return m.parseV6ReplyChecked(exCtx, iface, withdrawReply, mixedOpts, &naID, &v6IAPDIAID, prev)
			default:
				liveAtReacquire = m.DelegatedPrefixes()
				depAtReacquire = m.DeprecatedDelegatedPrefixesForRA()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeAcquire}
		if len(modes) != len(wantModes) || modes[2] != exchangeAcquire {
			t.Fatalf("modes = %v, want %v", modes, wantModes)
		}
		if len(liveAtReacquire) != 0 {
			t.Fatalf("live PDs after IA_NA NoBinding + IA_PD ValidLifetime=0 = %+v, want empty", liveAtReacquire)
		}
		if len(depAtReacquire) != 1 || depAtReacquire[0].Prefix != netip.MustParsePrefix("2606:4700:1000::/48") {
			t.Fatalf("deprecated PDs = %+v, want [2606:4700:1000::/48] deprecated (#19266)", depAtReacquire)
		}
	})

	t.Run("held IA_NA NoBinding + partial IA_PD ValidLifetime=0 withdraws named PD and re-acquires immediately", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Now().Truncate(time.Second))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var liveAtReacquire []DelegatedPrefix
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1: // Acquire IA_NA + two PDs (PD1 and PD2)
				iapd := &dhcpv6.OptIAPD{IaId: v6IAPDIAID}
				iapd.Options.Add(&dhcpv6.OptIAPrefix{
					PreferredLifetime: 100 * time.Second, ValidLifetime: 200 * time.Second,
					Prefix: &net.IPNet{IP: net.ParseIP("2606:4700:1000::"), Mask: net.CIDRMask(48, 128)},
				})
				iapd.Options.Add(&dhcpv6.OptIAPrefix{
					PreferredLifetime: 100 * time.Second, ValidLifetime: 200 * time.Second,
					Prefix: &net.IPNet{IP: net.ParseIP("2606:4700:2000::"), Mask: net.CIDRMask(48, 128)},
				})
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
					iapd,
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1 RENEW: IA_NA NoBinding + PD1 withdrawn (PD2 omitted)
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 0),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			default:
				liveAtReacquire = m.DelegatedPrefixes()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeAcquire}
		if len(modes) != len(wantModes) || modes[2] != exchangeAcquire {
			t.Fatalf("modes = %v, want %v (must re-acquire immediately for held IA_NA NoBinding without waiting for T2)", modes, wantModes)
		}
		if len(liveAtReacquire) != 1 || liveAtReacquire[0].Prefix != netip.MustParsePrefix("2606:4700:2000::/48") {
			t.Fatalf("live PDs = %+v, want only co-held [2606:4700:2000::/48] remaining", liveAtReacquire)
		}
	})
}

func TestMergeV6RequestedIANADoesNotResurrectExpiredRA19384(t *testing.T) {
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	gw := netip.MustParseAddr("fe80::1")
	expiredRoute := LeaseRoute{Destination: netip.MustParsePrefix("2001:db8:dead::/48"), Gateway: gw}
	liveRoute := LeaseRoute{Destination: netip.MustParsePrefix("2001:db8:beef::/48"), Gateway: gw}

	t.Run("unit: mergeV6RequestedIANA drops expired gateway and routes while keeping live ones", func(t *testing.T) {
		prev := &Lease{
			Interface:           "wan0",
			Family:              AFInet6,
			LeaseTime:           time.Hour,
			Obtained:            base,
			leaseExpiryApplies:  true,
			Gateway:             gw,
			raGatewayExpiresAt:  base.Add(5 * time.Second), // expired at base+10s
			raGatewayPreference: raPrefHigh,
			ClasslessRoutes:     []LeaseRoute{expiredRoute, liveRoute},
			raRouteExpires: map[raRouteKey]time.Time{
				leaseRouteKey(expiredRoute): base.Add(5 * time.Second),  // expired at base+10s
				leaseRouteKey(liveRoute):    base.Add(60 * time.Second), // still live at base+10s
			},
		}
		reqLease := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime:          time.Hour,
			Obtained:           base.Add(10 * time.Second),
			leaseExpiryApplies: true,
		}

		merged := mergeV6RequestedIANA(prev, reqLease, base.Add(10*time.Second))
		if merged.Gateway.IsValid() || !merged.raGatewayExpiresAt.IsZero() {
			t.Fatalf("expired RA gateway resurrected: gw=%v exp=%v", merged.Gateway, merged.raGatewayExpiresAt)
		}
		if len(merged.ClasslessRoutes) != 1 || merged.ClasslessRoutes[0] != liveRoute {
			t.Fatalf("merged ClasslessRoutes = %+v, want only live route %+v", merged.ClasslessRoutes, liveRoute)
		}
	})

	t.Run("run loop: Leg B REQUEST skips redundant RA sampling and does not resurrect RA expired during RTT", func(t *testing.T) {
		hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
		naID := v6IANAIAID(hw)
		serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
		mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}

		clk := newFakeV6Clock19384(t, base)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var raSamples int
		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
			routerAdvertisementsForTest: func(context.Context, string) []observedRouter {
				raSamples++
				if raSamples == 1 {
					return []observedRouter{{
						addr:     gw,
						lifetime: 55 * time.Second, // expires at T+55s (5s after T1=50s)
						pref:     raPrefMedium,
						observed: clk.Now(),
					}}
				}
				return nil
			},
		}

		var modes []dhcpExchangeMode
		var raSamplesBeforeReq, raSamplesAfterReq int
		var leaseAtNext *Lease
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1=50s: gateway still has 5s left
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3: // REQUEST RTT takes 10s (T+50s -> T+60s), crossing gateway expiry at T+55s
				raSamplesBeforeReq = raSamples
				clk.Advance(10 * time.Second)
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, true, false), &naID, &v6IAPDIAID, nil)
			default:
				raSamplesAfterReq = raSamples
				leaseAtNext = m.LeaseFor("wan0", AFInet6)
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		if raSamplesAfterReq != raSamplesBeforeReq {
			t.Fatalf("RA sampler ran during exchangeRequest: before=%d after=%d (must match doDHCPv6WithRA parity)", raSamplesBeforeReq, raSamplesAfterReq)
		}
		if leaseAtNext == nil || leaseAtNext.Address != netip.MustParsePrefix("2606:4700::50/128") {
			t.Fatalf("leaseAtNext = %+v, want 2606:4700::50/128", leaseAtNext)
		}
		if leaseAtNext.Gateway.IsValid() {
			t.Fatalf("expired RA gateway %v was resurrected across REQUEST RTT", leaseAtNext.Gateway)
		}
	})
}

func TestRunDHCPv6ShorterReestablishedIATimerAndGuards19384(t *testing.T) {
	hw := net.HardwareAddr{0x02, 0, 0, 0x0a, 0x0b, 0x0c}
	naID := v6IANAIAID(hw)
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}}
	mixedOpts := &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}, RAIface: "lan0"}

	t.Run("Leg A: shorter re-established IA_PD drives next T1 wait", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var n int
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			n++
			switch n {
			case 1: // IA_NA 200s (T1=100s), no PD
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1 RENEW: IA_NA renewed 200s (T1=100s), IA_PD NoBinding
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 200*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3: // REQUEST grants shorter IA_PD 40s (T1=20s)
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 40*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
			default:
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		waits := clk.Waits()
		if len(waits) < 2 || waits[0] != 100*time.Second || waits[1] != 20*time.Second {
			t.Fatalf("timerWaits = %v, want [100s, 20s] (shorter re-established PD T1)", waits)
		}
	})

	t.Run("Leg B: shorter re-established IA_NA drives next T1 wait", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var n int
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			n++
			switch n {
			case 1: // IA_PD 200s (T1=100s), no IA_NA
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 200*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2: // T1 RENEW: IA_PD renewed 200s (T1=100s), IA_NA NoBinding
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 200*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3: // REQUEST grants shorter IA_NA 40s (T1=20s)
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 40*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, true, false), &naID, &v6IAPDIAID, nil)
			default:
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		waits := clk.Waits()
		if len(waits) < 2 || waits[0] != 100*time.Second || waits[1] != 20*time.Second {
			t.Fatalf("timerWaits = %v, want [100s, 20s] (shorter re-established IA_NA T1)", waits)
		}
	})

	t.Run("Leg A skips commitLease if renewed IA_NA expired during REQUEST RTT", func(t *testing.T) {
		clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:               map[clientKey]*Lease{},
			delegatedPDs:         map[string][]DelegatedPrefix{},
			deprecatedPDs:        map[string][]deprecatedPD{},
			v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
			nowForTest:           clk.Now,
			afterForTest:         clk.After,
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
		}

		var modes []dhcpExchangeMode
		var pdsAtReacquire []DelegatedPrefix
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			modes = append(modes, mode)
			switch len(modes) {
			case 1:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 20*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
			case 2:
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIANAAddr19384(naID, "2606:4700::50", 20*time.Second),
					makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
			case 3: // Clock advances 25s (> 20s lease) during REQUEST RTT
				clk.Advance(25 * time.Second)
				reply := makeV6Reply19384(t, serverDUID,
					makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
				)
				return m.parseV6ReplyChecked(exCtx, iface, reply, scopedV6OptionsForRequest(mixedOpts, false, true), &naID, &v6IAPDIAID, nil)
			default: // Next loop iteration sees expired IA_NA, abandons and re-acquires
				pdsAtReacquire = m.DelegatedPrefixes()
				cancel()
				return nil, context.Canceled
			}
		}

		done := make(chan struct{})
		go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatal("runDHCPv6 did not terminate")
		}
		defer disarmRecompile(m)

		wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRequest, exchangeAcquire}
		if len(modes) != len(wantModes) || modes[3] != exchangeAcquire {
			t.Fatalf("modes = %v, want %v", modes, wantModes)
		}
		if len(pdsAtReacquire) != 0 {
			t.Fatalf("DelegatedPrefixes = %+v, want empty (must skip commit when IA_NA expired during REQUEST)", pdsAtReacquire)
		}
	})

	for _, leg := range []string{"LegA", "LegB"} {
		t.Run("mid-REQUEST cancellation tears down cleanly ("+leg+")", func(t *testing.T) {
			clk := newFakeV6Clock19384(t, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var removed []*Lease
			m := &Manager{
				leases:               map[clientKey]*Lease{},
				delegatedPDs:         map[string][]DelegatedPrefix{},
				deprecatedPDs:        map[string][]deprecatedPD{},
				v6opts:               map[string]*DHCPv6Options{"wan0": mixedOpts},
				nowForTest:           clk.Now,
				afterForTest:         clk.After,
				waitLinkLocalForTest: func(context.Context, string, time.Duration) error { return nil },
				removeAddressForTest: func(_ string, lease *Lease) { removed = append(removed, lease) },
			}

			var modes []dhcpExchangeMode
			m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
				modes = append(modes, mode)
				switch len(modes) {
				case 1:
					if leg == "LegA" {
						reply := makeV6Reply19384(t, serverDUID,
							makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
							makeOptIAPDStatus19384(iana.StatusNoPrefixAvail, "no prefixes"),
						)
						return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
					}
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAStatus19384(naID, iana.StatusNoAddrsAvail, "no addresses"),
						makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, nil)
				case 2:
					if leg == "LegA" {
						reply := makeV6Reply19384(t, serverDUID,
							makeOptIANAAddr19384(naID, "2606:4700::50", 100*time.Second),
							makeOptIAPDStatus19384(iana.StatusNoBinding, "no binding"),
						)
						return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
					}
					reply := makeV6Reply19384(t, serverDUID,
						makeOptIANAStatus19384(naID, iana.StatusNoBinding, "no binding"),
						makeOptIAPDPrefix19384("2606:4700:1000::", 48, 100*time.Second),
					)
					return m.parseV6ReplyChecked(exCtx, iface, reply, mixedOpts, &naID, &v6IAPDIAID, prev)
				default:
					cancel()
					return nil, context.Canceled
				}
			}

			done := make(chan struct{})
			go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				cancel()
				t.Fatal("runDHCPv6 did not terminate on mid-REQUEST cancel")
			}
			defer disarmRecompile(m)

			wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRequest}
			if len(modes) != len(wantModes) || modes[2] != exchangeRequest {
				t.Fatalf("modes = %v, want %v", modes, wantModes)
			}
			if got := m.LeaseFor("wan0", AFInet6); got != nil {
				t.Fatalf("lease remained after mid-REQUEST cancel: %+v", got)
			}
			if got := m.DelegatedPrefixes(); len(got) != 0 {
				t.Fatalf("PDs remained after mid-REQUEST cancel: %+v", got)
			}
			if leg == "LegA" && len(removed) == 0 {
				t.Fatal("held IA_NA address was not removed on mid-REQUEST cancel")
			}
		})
	}
}
