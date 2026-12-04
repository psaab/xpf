package userspace

import (
	"encoding/binary"
	"testing"
)

// The event-stream producer appends ingress identity and stable policy rule ID
// after existing metadata, followed by handshake state and source-NAT provenance.
// The variable rule-ID length and truncated legacy frames must preserve defaults.
func TestDecodeSessionEventCarriesIngressRuleAndHandshakeState10888(t *testing.T) {
	const ruleID = "lan->wan/allow-web"
	payload := make([]byte, 182+len(ruleID))
	payload[0], payload[1] = 6, 6
	binary.LittleEndian.PutUint64(payload[140:148], 0x1234)
	binary.LittleEndian.PutUint64(payload[148:156], 0x55)
	binary.LittleEndian.PutUint32(payload[156:160], 7)
	payload[160] = 2
	binary.LittleEndian.PutUint32(payload[161:165], 8)
	binary.LittleEndian.PutUint32(payload[165:169], 9)
	payload[169] = 1  // source-NAT ICMP identity is present
	payload[170] = 13 // ICMP type
	payload[171] = 7  // ICMP code
	binary.LittleEndian.PutUint32(payload[172:176], 4242)
	binary.LittleEndian.PutUint16(payload[176:178], 51)
	binary.LittleEndian.PutUint16(payload[178:180], uint16(len(ruleID)))
	copy(payload[180:], ruleID)
	payload[180+len(ruleID)] = 3 // TCPHandshakeState: SynAckFirstPending
	payload[181+len(ruleID)] = 2 // SourceNatProvenance: static.

	delta, ok := decodeSessionEvent(payload)
	if !ok {
		t.Fatal("complete session-open payload was rejected")
	}
	if !delta.SourceNatICMPValid || delta.SourceNatICMPType != 13 || delta.SourceNatICMPCode != 7 ||
		delta.IngressIfindex != 4242 || delta.IngressVLANID != 51 || delta.PolicyRuleID != ruleID {
		t.Fatalf("decoded identity = ICMP %v/%d/%d ifindex %d vlan %d rule %q",
			delta.SourceNatICMPValid, delta.SourceNatICMPType, delta.SourceNatICMPCode,
			delta.IngressIfindex, delta.IngressVLANID, delta.PolicyRuleID)
	}
	if delta.TCPHandshakeState != 3 {
		t.Fatalf("decoded TCPHandshakeState = %d, want SynAckFirstPending (3)", delta.TCPHandshakeState)
	}
	if delta.SourceNatProvenance != 2 {
		t.Fatalf("decoded SourceNatProvenance = %d, want static (2)", delta.SourceNatProvenance)
	}
	unknownStagePayload := append([]byte(nil), payload...)
	unknownStagePayload[len(unknownStagePayload)-2] = 99
	unknownStageDelta, ok := decodeSessionEvent(unknownStagePayload)
	if !ok || unknownStageDelta.TCPHandshakeState != 4 {
		t.Fatalf("unknown handshake state: ok=%v state=%d, want true/Established (4)",
			ok, unknownStageDelta.TCPHandshakeState)
	}
	emptyRulePayload := append([]byte(nil), payload[:180]...)
	binary.LittleEndian.PutUint16(emptyRulePayload[178:180], 0)
	emptyRulePayload = append(emptyRulePayload, 2, 2)
	emptyRuleDelta, ok := decodeSessionEvent(emptyRulePayload)
	if !ok || emptyRuleDelta.PolicyRuleID != "" || emptyRuleDelta.TCPHandshakeState != 2 ||
		emptyRuleDelta.SourceNatProvenance != 2 {
		t.Fatalf("empty-rule frame: ok=%v rule=%q state=%d provenance=%d, want true/empty/2/2",
			ok, emptyRuleDelta.PolicyRuleID, emptyRuleDelta.TCPHandshakeState, emptyRuleDelta.SourceNatProvenance)
	}
	// A legacy frame with the rule ID but without handshake/provenance defaults
	// both fields to 0 (established behavior / unknown source-NAT origin).
	legacyWithoutHandshake, ok := decodeSessionEvent(payload[:len(payload)-2])
	if !ok || legacyWithoutHandshake.TCPHandshakeState != 0 ||
		legacyWithoutHandshake.SourceNatProvenance != 0 {
		t.Fatalf("legacy frame without handshake/provenance: ok=%v state=%d provenance=%d, want true/0/0",
			ok, legacyWithoutHandshake.TCPHandshakeState, legacyWithoutHandshake.SourceNatProvenance)
	}

	legacy, ok := decodeSessionEvent(payload[:169])
	if !ok {
		t.Fatal("legacy payload ending after install-table trailer was rejected")
	}
	if legacy.IngressIfindex != 0 || legacy.IngressVLANID != 0 || legacy.PolicyRuleID != "" {
		t.Fatalf("legacy payload fabricated identity: %+v", legacy)
	}
}

func TestDecodeSessionEventSourceNatProvenance12187(t *testing.T) {
	for _, family := range []struct {
		name     string
		wireAF   byte
		addrSize int
	}{
		{name: "v4", wireAF: 4, addrSize: 4},
		{name: "v6", wireAF: 6, addrSize: 16},
	} {
		t.Run(family.name, func(t *testing.T) {
			baseLen := 32 + 5*family.addrSize + 12
			handshakeOffset := baseLen + 56
			for _, tc := range []struct {
				name          string
				provenance    byte
				hasProvenance bool
				want          uint8
			}{
				{name: "legacy missing byte", want: 0},
				{name: "unknown", provenance: 0, hasProvenance: true, want: 0},
				{name: "dynamic", provenance: 1, hasProvenance: true, want: 1},
				{name: "static", provenance: 2, hasProvenance: true, want: 2},
				{name: "unknown future value", provenance: 255, hasProvenance: true, want: 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					payload := make([]byte, baseLen+57)
					payload[0], payload[1] = family.wireAF, 6
					// The fixed-width fields before this tail are zero-filled;
					// a zero-length policy-rule ID still has its two-byte prefix.
					payload[handshakeOffset] = 4
					if tc.hasProvenance {
						payload = append(payload, tc.provenance)
					}

					delta, ok := decodeSessionEvent(payload)
					if !ok {
						t.Fatal("decodeSessionEvent rejected a valid open/update payload")
					}
					if delta.TCPHandshakeState != 4 {
						t.Fatalf("TCPHandshakeState=%d, want 4", delta.TCPHandshakeState)
					}
					if delta.SourceNatProvenance != tc.want {
						t.Fatalf("SourceNatProvenance=%d, want %d", delta.SourceNatProvenance, tc.want)
					}
				})
			}
		})
	}
}

func TestDecodeSessionCloseCarriesIngressIdentity11070(t *testing.T) {
	payload := make([]byte, 42)
	payload[0] = 4
	payload[35] = 1 // legacy purge-retirement marker keeps its old offset
	binary.LittleEndian.PutUint32(payload[36:40], 4242)
	binary.LittleEndian.PutUint16(payload[40:42], 51)
	got, ok := decodeSessionCloseEvent(payload)
	if !ok || got.IngressIfindex != 4242 || got.IngressVLANID != 51 || !got.PurgeRetirement {
		t.Fatalf("new close decode: ok=%v delta=%+v", ok, got)
	}

	legacy := make([]byte, 36)
	copy(legacy[:35], payload[:35])
	legacy[35] = payload[35]
	got, ok = decodeSessionCloseEvent(legacy)
	if !ok || got.IngressIfindex != 0 || got.IngressVLANID != 0 || !got.PurgeRetirement {
		t.Fatalf("legacy close decode: ok=%v delta=%+v", ok, got)
	}
}

func TestDecodeSessionCloseCarriesSessionID19045(t *testing.T) {
	for _, tc := range []struct {
		name       string
		af         byte
		legacyLen  int
		wantID     uint64
		markerOff  int
		ingressOff int
	}{
		{"v4", 4, 42, 0x0001000000001904, 35, 36},
		{"v6", 6, 66, 0x0002000000001905, 59, 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := make([]byte, tc.legacyLen+8)
			payload[0] = tc.af
			payload[tc.markerOff] = 1
			binary.LittleEndian.PutUint32(payload[tc.ingressOff:tc.ingressOff+4], 4242)
			binary.LittleEndian.PutUint16(payload[tc.ingressOff+4:tc.ingressOff+6], 51)
			binary.LittleEndian.PutUint64(payload[tc.legacyLen:tc.legacyLen+8], tc.wantID)

			got, ok := decodeSessionCloseEvent(payload)
			if !ok {
				t.Fatal("decodeSessionCloseEvent rejected full frame with session_id")
			}
			if got.RTFlowSessionID != tc.wantID || got.IngressIfindex != 4242 || got.IngressVLANID != 51 || !got.PurgeRetirement {
				t.Fatalf("full close decode: got=%+v want sessionID=%#x", got, tc.wantID)
			}

			// Shorter legacy frame (without trailing 8-byte session_id) must
			// remain decodable with RTFlowSessionID == 0.
			legacy, ok := decodeSessionCloseEvent(payload[:tc.legacyLen])
			if !ok {
				t.Fatal("decodeSessionCloseEvent rejected legacy frame without session_id")
			}
			if legacy.RTFlowSessionID != 0 || legacy.IngressIfindex != 4242 || legacy.IngressVLANID != 51 || !legacy.PurgeRetirement {
				t.Fatalf("legacy close decode: got=%+v want sessionID=0", legacy)
			}
		})
	}
}
