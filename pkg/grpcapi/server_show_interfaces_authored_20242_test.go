package grpcapi

import (
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/nicstats"
	"github.com/vishvananda/netlink"
)

// TestShowInterfacesExtensiveAndDetailSlashAuthored20242 verifies that gRPC
// showInterfacesExtensive and showInterfacesDetail resolve kernel dash-named
// netdevs ("ge-0-0-1") back to their authored Junos names ("ge-0/0/1") so
// Description, Speed, Duplex, unit-0 Security zone (including the #12899
// quarantine qualifier), and both slash/dash selector spellings work (#20242).
func TestShowInterfacesExtensiveAndDetailSlashAuthored20242(t *testing.T) {
	if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide under the frozen fold")
	}

	origLinkList := netlinkLinkListGRPC
	origAddrList := netlinkAddrListGRPC
	origNICStats := readNICStatsGRPC
	t.Cleanup(func() {
		netlinkLinkListGRPC = origLinkList
		netlinkAddrListGRPC = origAddrList
		readNICStatsGRPC = origNICStats
	})

	fakeLink := &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Index:     7,
			Name:      "ge-0-0-1",
			Flags:     net.FlagUp,
			OperState: netlink.OperUp,
			MTU:       1500,
			EncapType: "ether",
			Statistics: &netlink.LinkStatistics{
				RxPackets: 42,
				RxBytes:   4200,
				TxPackets: 24,
				TxBytes:   2400,
			},
		},
	}
	netlinkLinkListGRPC = func() ([]netlink.Link, error) {
		return []netlink.Link{fakeLink}, nil
	}
	netlinkAddrListGRPC = func(netlink.Link, int) ([]netlink.Addr, error) {
		return nil, nil
	}
	readNICStatsGRPC = func(string) nicstats.HWDrops {
		return nicstats.HWDrops{}
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"zzq17760": {Name: "zzq17760", Interfaces: []string{"ge-0/0/1.50"}},
				"zzq8100":  {Name: "zzq8100", Interfaces: []string{"ge-0/0/1.0"}},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:        "ge-0/0/1",
					Description: "WAN-Uplink",
					Speed:       "10g",
					Duplex:      "full-duplex",
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0},
						50: {Number: 50, VlanID: 50},
					},
				},
			},
		},
	}

	s := &Server{}
	for _, selector := range []string{"", "ge-0/0/1", "ge-0-0-1"} {
		t.Run("extensive/filter="+selector, func(t *testing.T) {
			var buf strings.Builder
			if err := s.showInterfacesExtensive(cfg, selector, &buf); err != nil {
				t.Fatalf("showInterfacesExtensive(%q): %v", selector, err)
			}
			out := buf.String()
			for _, want := range []string{
				"Physical interface: ge-0/0/1, Enabled, Physical link is Up",
				"Description: WAN-Uplink",
				"Speed: 10g",
				"Duplex: full-duplex",
				"Security zone: zzq8100 " + config.ZoneQuarantineInterfacesQualifier,
			} {
				if !strings.Contains(out, want) {
					t.Errorf("extensive(%q) missing %q:\n%s", selector, want, out)
				}
			}
			if strings.Contains(out, "Security zone: zzq17760") {
				t.Errorf("extensive(%q) misattributed unit-50 zone to physical row:\n%s", selector, out)
			}
		})

		t.Run("detail/filter="+selector, func(t *testing.T) {
			var buf strings.Builder
			if err := s.showInterfacesDetail(cfg, selector, &buf); err != nil {
				t.Fatalf("showInterfacesDetail(%q): %v", selector, err)
			}
			out := buf.String()
			for _, want := range []string{
				"Physical interface: ge-0/0/1, Enabled, Physical link is Up",
				"Description: WAN-Uplink",
				"Security zone: zzq8100 " + config.ZoneQuarantineInterfacesQualifier,
				"Logical interface ge-0/0/1.0",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("detail(%q) missing %q:\n%s", selector, want, out)
				}
			}
			if strings.Contains(out, "Security zone: zzq17760") {
				t.Errorf("detail(%q) misattributed unit-50 zone to physical row:\n%s", selector, out)
			}
		})

		t.Run("statistics/filter="+selector, func(t *testing.T) {
			var buf strings.Builder
			if err := s.showInterfacesStatistics(cfg, selector, &buf); err != nil {
				t.Fatalf("showInterfacesStatistics(%q): %v", selector, err)
			}
			out := buf.String()
			if !strings.Contains(out, "ge-0/0/1") || strings.Contains(out, "ge-0-0-1") {
				t.Errorf("statistics(%q) expected authored name ge-0/0/1 (not ge-0-0-1):\n%s", selector, out)
			}
		})
	}
}
