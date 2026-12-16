package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestHostInboundViewAdmitCustomPCPListenPort_20011 verifies that the Go
// host-inbound classifier honors ZoneHostInboundView.PCPListenPort when
// matching "pcp", closing default UDP/5351 when PCP listens on a custom port.
func TestHostInboundViewAdmitCustomPCPListenPort_20011(t *testing.T) {
	v := ZoneHostInboundView{
		Zone:           "trust",
		SystemServices: []string{"pcp"},
		PCPListenPort:  5555,
	}
	for _, fam := range []string{"ip", "ip6"} {
		tok, kind, admitted := hostInboundViewAdmit(v, config.HostInboundProtoUDP, 5555, nil, fam)
		if !admitted || tok != "pcp" || kind != "system-services" {
			t.Fatalf("family %s UDP/5555: got (%q, %q, %v), want (pcp, system-services, true)", fam, tok, kind, admitted)
		}
		if _, _, oldAdmitted := hostInboundViewAdmit(v, config.HostInboundProtoUDP, 5351, nil, fam); oldAdmitted {
			t.Fatalf("family %s UDP/5351 must NOT be admitted when PCPListenPort=5555", fam)
		}
	}
}
