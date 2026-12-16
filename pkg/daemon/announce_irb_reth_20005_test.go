package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// TestDirectAndLegacyAnnounceEmitIRBGatewayOverReth20005 pins #20005 on the
// daemon announce entry points: both directSendGARPs (no-reth-vrrp / direct
// mode) and sendVRRPModeNonVIPAnnounce (legacy VRRP mode) MUST announce an IRB
// gateway over RETH bridge members on RG activation so bridged hosts and L2
// switches immediately rebind their default gateway ARP/NDP and FDB state.
func TestDirectAndLegacyAnnounceEmitIRBGatewayOverReth20005(t *testing.T) {
	buildStore := func(direct bool) *configstore.Store {
		t.Helper()
		mode := "set chassis cluster no-private-rg-election\n"
		if direct {
			mode = ""
		}
		text := "" +
			"set chassis cluster cluster-id 1\n" +
			"set chassis cluster authentication-key test-cluster-psk-20005\n" +
			"set chassis cluster control-interface em0\n" +
			"set chassis cluster peer-address 10.99.0.2\n" +
			"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n" +
			mode +
			"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
			"set chassis cluster redundancy-group 1 node 1 priority 100\n" +
			"set chassis cluster redundancy-group 1 gratuitous-arp-count 4\n" +
			"set interfaces reth0 redundant-ether-options redundancy-group 1\n" +
			"set interfaces reth0 vlan-tagging\n" +
			"set interfaces reth0 unit 100 vlan-id 100\n" +
			"set interfaces reth0 unit 100 family bridge\n" +
			"set interfaces ge-0/0/0 gigether-options redundant-parent reth0\n" +
			"set interfaces ge-7/0/0 gigether-options redundant-parent reth0\n" +
			"set interfaces irb unit 10 family inet address 192.168.10.1/24\n" +
			"set interfaces irb unit 10 family inet6 address 2001:db8:10::1/64\n" +
			"set bridge-domains bd10 vlan-id-list 100\n" +
			"set bridge-domains bd10 interface reth0.100\n" +
			"set bridge-domains bd10 routing-interface irb.10\n"
		return fenceTestStore(t, text)
	}

	// Direct mode: directSendGARPs announces br-bd10 v4 GARP + v6 NA.
	t.Run("direct_mode", func(t *testing.T) {
		var calls []announceCall17052
		installAnnounceCapture17052(t, &calls)
		sm := newRGStateMachine()
		sm.SetCluster(true)
		d := &Daemon{
			store:             buildStore(true),
			directAnnounceSeq: map[int]uint64{1: 1},
			directVIPOwned:    map[int]bool{1: true},
			rgStates:          map[int]*rgStateMachine{1: sm},
		}
		if !d.isNoRethVRRP() {
			t.Fatal("fixture: expected direct mode")
		}
		d.directSendGARPs(1)

		var sawV4, sawV6 bool
		for _, c := range calls {
			if c.Iface == "br-bd10" && c.IP == "192.168.10.1" && c.Kind == "garp" && c.Count == 4 {
				sawV4 = true
			}
			if c.Iface == "br-bd10" && c.IP == "2001:db8:10::1" && c.Kind == "na" && c.Count == 4 {
				sawV6 = true
			}
		}
		if !sawV4 || !sawV6 {
			t.Fatalf("#20005 directSendGARPs missed IRB gateway announcements: sawV4=%v sawV6=%v calls=%+v",
				sawV4, sawV6, calls)
		}
	})

	// Legacy VRRP mode: sendVRRPModeNonVIPAnnounce announces br-bd10 v4 GARP + v6 NA.
	t.Run("legacy_vrrp_mode", func(t *testing.T) {
		var calls []announceCall17052
		installAnnounceCapture17052(t, &calls)
		store := buildStore(false)
		sm := newRGStateMachine()
		sm.SetCluster(true)
		_, gen := sm.CurrentActivation()

		d := &Daemon{
			store:           store,
			rgStates:        map[int]*rgStateMachine{1: sm},
			nonVIPAnnounced: map[int]uint64{1: gen},
		}
		if d.isNoRethVRRP() {
			t.Fatal("fixture: expected legacy VRRP mode")
		}
		res := d.sendVRRPModeNonVIPAnnounce(1, gen)
		if res.Sent < 2 || res.FirstErr != nil {
			t.Fatalf("sendVRRPModeNonVIPAnnounce = %+v, calls=%+v", res, calls)
		}
		var sawV4, sawV6 bool
		for _, c := range calls {
			if c.Iface == "br-bd10" && c.IP == "192.168.10.1" && c.Kind == "garp" && c.Count == 4 {
				sawV4 = true
			}
			if c.Iface == "br-bd10" && c.IP == "2001:db8:10::1" && c.Kind == "na" && c.Count == 4 {
				sawV6 = true
			}
		}
		if !sawV4 || !sawV6 {
			t.Fatalf("#20005 legacy VRRP non-VIP announce missed IRB gateway announcements: sawV4=%v sawV6=%v calls=%+v",
				sawV4, sawV6, calls)
		}
	})

	// Sanity check: config helper stays clean on nil config.
	var nilCfg *config.Config
	if got := nilCfg.BridgeIRBGatewaysForRG(1); got != nil {
		t.Fatalf("nilCfg.BridgeIRBGatewaysForRG(1) = %v, want nil", got)
	}
}
