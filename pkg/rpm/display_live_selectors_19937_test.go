package rpm

import (
	"bytes"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestWriteProbeResultsLiveSelectorsAndRedaction_19937 pins #19937:
//   - Two live TCP tests sharing a target with different ports / routing
//     instances render distinct endpoint and path provenance.
//   - Source address, next-hop, and configured/resolved destination interface
//     appear on live rows captured at creation time (without reading current config).
//   - Private identity tokens are never exposed.
//   - HTTP credential URLs remain redacted.
func TestWriteProbeResultsLiveSelectorsAndRedaction_19937(t *testing.T) {
	rethMap := map[string]string{"reth0": "ge-0/0/1"}
	tcpA := &config.RPMTest{
		Name:                 "port-443",
		ProbeType:            "tcp-ping",
		Target:               "198.51.100.10",
		DestPort:             443,
		SourceAddress:        "192.0.2.1",
		RoutingInstance:      "ISP-A",
		NextHop:              "192.0.2.254",
		DestinationInterface: "reth0.0",
	}
	tcpB := &config.RPMTest{
		Name:            "port-8443",
		ProbeType:       "tcp-ping",
		Target:          "198.51.100.10",
		DestPort:        8443,
		RoutingInstance: "ISP-B",
	}
	httpT := &config.RPMTest{
		Name:      "health",
		ProbeType: "http-get",
		Target:    "https://user:SECRET-PW@health.example.test/check?token=SECRET-QS",
		DestPort:  9999, // inert for http-get; must NOT render as TCP port
	}

	resA := newProbeResult("WAN", tcpA, rethMap, nil, nil)
	resA.LastStatus = "pass"
	resB := newProbeResult("WAN", tcpB, rethMap, nil, nil)
	resB.LastStatus = "fail"
	resHTTP := newProbeResult("WEB", httpT, rethMap, nil, nil)
	resHTTP.LastStatus = "pass"

	var buf bytes.Buffer
	WriteProbeResults(&buf, []*ProbeResult{resA, resB, resHTTP})
	out := buf.String()

	for _, want := range []string{
		"Type: tcp-ping, Target: 198.51.100.10, Destination port: 443",
		"Source: 192.0.2.1",
		"Routing instance: ISP-A",
		"Next hop: 192.0.2.254",
		"Destination interface: reth0.0 (resolved: ge-0-0-1)",
		"Type: tcp-ping, Target: 198.51.100.10, Destination port: 8443",
		"Routing instance: ISP-B",
		"Type: http-get, Target: https://<redacted>@health.example.test/check?<redacted>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("live RPM output missing %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{"SECRET-PW", "SECRET-QS", "Destination port: 9999", "\x00"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("live RPM output leaked forbidden text %q:\n%s", forbidden, out)
		}
	}
}
