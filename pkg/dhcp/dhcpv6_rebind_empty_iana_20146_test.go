package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

func TestRebindPartnerNoAddrsAvailOnEmptyIANAExtendsHeldPD20146(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	primaryServer := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x01}}
	partnerServer := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x02}}
	clientDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}}
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}

	heldPrefix := netip.MustParsePrefix("2606:4700:4200::/56")
	prevLease := &Lease{
		Interface:    "wan0",
		Family:       AFInet6,
		LeaseTime:    time.Hour,
		Obtained:     t0,
		v6ServerDUID: primaryServer,
	}
	prevPDs := []DelegatedPrefix{{
		Interface:         "wan0",
		Prefix:            heldPrefix,
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}}
	mods := []dhcpv6.Modifier{dhcpv6.WithClientID(clientDUID)}
	// Mixed ia-na + ia-pd client holding PD without an IA_NA address:
	// buildV6RenewMessage emits an empty IA_NA (#19384) plus the held IA_PD.
	rebindReq, err := buildV6RenewMessage(mac, prevLease, prevPDs, true, mods, []string{"ia-na", "ia-pd"}, nil)
	if err != nil {
		t.Fatalf("buildV6RenewMessage: %v", err)
	}
	if len(rebindReq.Options.IANA()) != 1 || len(rebindReq.Options.IANA()[0].Options.Addresses()) != 0 {
		t.Fatalf("expected one empty IA_NA in REBIND request, got %+v", rebindReq.Options.IANA())
	}

	makePartnerReply := func(opts ...dhcpv6.Option) *dhcpv6.Message {
		m, err := dhcpv6.NewMessage()
		if err != nil {
			t.Fatalf("NewMessage: %v", err)
		}
		m.MessageType = dhcpv6.MessageTypeReply
		m.TransactionID = rebindReq.TransactionID
		m.AddOption(dhcpv6.OptClientID(clientDUID))
		m.AddOption(dhcpv6.OptServerID(partnerServer))
		for _, o := range opts {
			m.AddOption(o)
		}
		return m
	}

	ianaStatus := func(code iana.StatusCode) *dhcpv6.OptIANA {
		return &dhcpv6.OptIANA{
			IaId: rebindReq.Options.IANA()[0].IaId,
			Options: dhcpv6.IdentityOptions{
				Options: []dhcpv6.Option{&dhcpv6.OptStatusCode{StatusCode: code}},
			},
		}
	}
	iapdPrefix := func(cidr string, pref, valid time.Duration) *dhcpv6.OptIAPD {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("ParseCIDR(%s): %v", cidr, err)
		}
		return &dhcpv6.OptIAPD{
			IaId: rebindReq.Options.IAPD()[0].IaId,
			T1:   valid / 2,
			T2:   (valid * 4) / 5,
			Options: dhcpv6.PDOptions{
				Options: []dhcpv6.Option{
					&dhcpv6.OptIAPrefix{
						PreferredLifetime: pref,
						ValidLifetime:     valid,
						Prefix:            ipnet,
					},
				},
			},
		}
	}
	iapdStatus := func(code iana.StatusCode) *dhcpv6.OptIAPD {
		return &dhcpv6.OptIAPD{
			IaId: rebindReq.Options.IAPD()[0].IaId,
			Options: dhcpv6.PDOptions{
				Options: []dhcpv6.Option{&dhcpv6.OptStatusCode{StatusCode: code}},
			},
		}
	}

	mgr := NewManagerForTesting(nil)
	matcher := v6RenewMatcher(mgr, rebindReq, prevLease, true)

	// 1. Positive case (#20146): failover partner replies IA_NA NoAddrsAvail
	// alongside a live extension of the held IA_PD prefix. Must be accepted
	// by v6RenewMatcher AND extend the PD through parseV6ReplyChecked.
	partnerOK := makePartnerReply(
		ianaStatus(iana.StatusNoAddrsAvail),
		iapdPrefix(heldPrefix.String(), 3600*time.Second, 7200*time.Second),
	)
	if !matcher(partnerOK) {
		t.Fatal("v6RenewMatcher rejected partner REBIND Reply with empty-IA_NA NoAddrsAvail + held IA_PD extension")
	}
	naID := rebindReq.Options.IANA()[0].IaId
	pdID := rebindReq.Options.IAPD()[0].IaId
	parsed, err := mgr.parseV6ReplyChecked(
		context.Background(), "wan0", partnerOK,
		&DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}},
		&naID, &pdID, prevLease,
	)
	if err != nil {
		t.Fatalf("parseV6ReplyChecked failed on accepted partner reply: %v", err)
	}
	if len(parsed.prefixes) != 1 || parsed.prefixes[0].Prefix != heldPrefix || parsed.prefixes[0].ValidLifetime != 7200*time.Second {
		t.Fatalf("parsed prefixes = %+v, want extended %s (7200s)", parsed.prefixes, heldPrefix)
	}

	// 2. Negative controls: non-granting server teardown / non-extending shapes
	// must STILL be rejected by the #14997 gate.
	for _, tc := range []struct {
		name  string
		reply *dhcpv6.Message
	}{
		{
			name:  "empty IA_NA NoAddrsAvail with omitted IA_PD (no extension)",
			reply: makePartnerReply(ianaStatus(iana.StatusNoAddrsAvail)),
		},
		{
			name:  "empty IA_NA NoAddrsAvail with IA_PD NoPrefixAvail refusal",
			reply: makePartnerReply(ianaStatus(iana.StatusNoAddrsAvail), iapdStatus(iana.StatusNoPrefixAvail)),
		},
		{
			name:  "empty IA_NA NoAddrsAvail with IA_PD ValidLifetime=0 withdrawal",
			reply: makePartnerReply(ianaStatus(iana.StatusNoAddrsAvail), iapdPrefix(heldPrefix.String(), 0, 0)),
		},
		{
			name:  "empty IA_NA NoAddrsAvail with IA_PD replacement prefix",
			reply: makePartnerReply(ianaStatus(iana.StatusNoAddrsAvail), iapdPrefix("2606:4700:9900::/56", 3600*time.Second, 7200*time.Second)),
		},
	} {
		if matcher(tc.reply) {
			t.Errorf("v6RenewMatcher wrongly accepted non-granting teardown case %q", tc.name)
		}
	}

	// 3. Negative control when an IA_NA address IS held: non-Success on held
	// IA_NA must STILL be rejected even when IA_PD is extended.
	addressedPrev := *prevLease
	addressedPrev.Address = netip.MustParsePrefix("2606:4700::10/128")
	rebindAddressed, err := buildV6RenewMessage(mac, &addressedPrev, prevPDs, true, mods, []string{"ia-na", "ia-pd"}, nil)
	if err != nil {
		t.Fatalf("buildV6RenewMessage(addressed): %v", err)
	}
	matcherAddressed := v6RenewMatcher(mgr, rebindAddressed, &addressedPrev, true)
	refusedHeldNA := makePartnerReply(
		ianaStatus(iana.StatusNoBinding),
		iapdPrefix(heldPrefix.String(), 3600*time.Second, 7200*time.Second),
	)
	refusedHeldNA.TransactionID = rebindAddressed.TransactionID
	if matcherAddressed(refusedHeldNA) {
		t.Fatal("v6RenewMatcher wrongly accepted partner NoBinding on a HELD IA_NA")
	}
}
