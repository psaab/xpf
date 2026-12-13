package bmp

import (
	"net/netip"
	"testing"
)

// FuzzBMPDecode fuzzes the complete RFC 7854 wire frame decoder including the
// embedded RFC 4271/4760 BGP UPDATE parser against arbitrary/hostile inputs.
func FuzzBMPDecode(f *testing.F) {
	peer4 := netip.MustParseAddr("192.0.2.1")
	peer6 := netip.MustParseAddr("2001:db8::1")

	f.Add(buildInitiationFrame("frr", "FRRouting"))
	f.Add(buildPeerUpFrame(peer4, 65001, true))
	f.Add(buildPeerUpFrame(peer6, 65002, true))
	f.Add(buildPeerDownFrame(peer4, 65001, 4))
	f.Add(buildPeerDownFrame(peer4, 65001, 2))
	f.Add(buildStatsFrame(peer4, 65001))
	f.Add(buildTerminationFrame(0, "shutdown"))
	f.Add(buildRouteMonFrame(
		peer4, 65001, true,
		[]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		[]netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
	))
	f.Add([]byte{3, 0, 0, 0, 6, 4})

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := DecodeMessage(data)
		if err != nil {
			return
		}
		if msg == nil {
			t.Fatal("DecodeMessage returned nil msg with nil error")
		}
		for _, r := range msg.Routes {
			if !r.Prefix.IsValid() {
				t.Fatalf("DecodeMessage produced invalid prefix: %+v", r)
			}
		}
	})
}
