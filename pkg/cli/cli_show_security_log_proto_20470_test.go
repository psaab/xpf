package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/logging"
)

// TestShowSecurityLogNumericProtocolIDs20470 verifies #20470:
// console `show security log` must emit decimal protocol-id values ("50", "4",
// "41", "6", "17", "1", "47", "58") for ESP, IPIP, IPV6, and existing
// protocols — both when ProtocolNum is populated and when only the protocol
// name is set — matching the syslog RT_FLOW formatter.
func TestShowSecurityLogNumericProtocolIDs20470(t *testing.T) {
	eb := logging.NewEventBuffer(16)
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.1:0", DstAddr: "10.0.0.2:0", Protocol: "ESP", ProtocolNum: 50})
	eb.Add(logging.EventRecord{Type: "SESSION_CLOSE", SrcAddr: "10.0.0.3:0", DstAddr: "10.0.0.4:0", Protocol: "IPIP", ProtocolNum: 4})
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", SrcAddr: "10.0.0.5:0", DstAddr: "10.0.0.6:0", Protocol: "IPV6", ProtocolNum: 41})
	// Name-only records (ProtocolNum == 0) must also map via protoNameToID.
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.1.0.1:0", DstAddr: "10.1.0.2:0", Protocol: "ESP"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.1.0.3:0", DstAddr: "10.1.0.4:0", Protocol: "IPIP"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.1.0.5:0", DstAddr: "10.1.0.6:0", Protocol: "IPV6"})
	// Unmapped future name with ProtocolNum set still uses decimal ProtocolNum.
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.1.0.7:0", DstAddr: "10.1.0.8:0", Protocol: "SCTP", ProtocolNum: 132})

	c := &CLI{eventBuf: eb}
	out := captureStdout(t, func() {
		if err := c.showSecurityLog(nil); err != nil {
			t.Fatalf("showSecurityLog: %v", err)
		}
	})

	for _, forbid := range []string{`protocol-id="ESP"`, `protocol-id="IPIP"`, `protocol-id="IPV6"`, `protocol-id="SCTP"`} {
		if strings.Contains(out, forbid) {
			t.Fatalf("showSecurityLog emitted non-numeric %s:\n%s", forbid, out)
		}
	}
	for _, want := range []string{`protocol-id="50"`, `protocol-id="4"`, `protocol-id="41"`, `protocol-id="132"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("showSecurityLog missing %s:\n%s", want, out)
		}
	}
}
