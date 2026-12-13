package cluster

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

func TestSessionSyncAppIDWireRoundTrip19583(t *testing.T) {
	keyV4 := dataplane.SessionKey{
		SrcIP:    [4]byte{10, 0, 1, 10},
		DstIP:    [4]byte{198, 51, 100, 20},
		SrcPort:  50000,
		DstPort:  443,
		Protocol: 6,
	}
	valV4 := dataplane.SessionValue{
		State:       dataplane.SessStateEstablished,
		IngressZone: 1,
		EgressZone:  2,
		ALGType:     0,
		LogFlags:    dataplane.LogFlagSessionInit,
		AppID:       config.AssignedAppID(60004), // junos:QUIC
	}
	payloadV4 := encodeSessionV4Payload(keyV4, valV4)
	gotKeyV4, gotValV4, ok := decodeSessionV4Payload(payloadV4)
	if !ok {
		t.Fatal("decodeSessionV4 failed")
	}
	if gotKeyV4 != keyV4 {
		t.Fatalf("v4 key mismatch: got %+v want %+v", gotKeyV4, keyV4)
	}
	if gotValV4.AppID != 60004 {
		t.Fatalf("v4 AppID=%d want 60004", gotValV4.AppID)
	}
	if gotValV4.LogFlags != dataplane.LogFlagSessionInit {
		t.Fatalf("v4 LogFlags=%d want %d", gotValV4.LogFlags, dataplane.LogFlagSessionInit)
	}

	keyV6 := dataplane.SessionKeyV6{
		SrcIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 10},
		DstIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 20},
		SrcPort:  51000,
		DstPort:  443,
		Protocol: 6,
	}
	valV6 := dataplane.SessionValueV6{
		State:       dataplane.SessStateEstablished,
		IngressZone: 1,
		EgressZone:  2,
		LogFlags:    dataplane.LogFlagSessionClose,
		AppID:       config.AssignedAppID(61001), // custom L7 app
	}
	payloadV6 := encodeSessionV6Payload(keyV6, valV6)
	gotKeyV6, gotValV6, ok := decodeSessionV6Payload(payloadV6)
	if !ok {
		t.Fatal("decodeSessionV6 failed")
	}
	if gotKeyV6 != keyV6 {
		t.Fatalf("v6 key mismatch: got %+v want %+v", gotKeyV6, keyV6)
	}
	if gotValV6.AppID != 61001 {
		t.Fatalf("v6 AppID=%d want 61001", gotValV6.AppID)
	}
	if gotValV6.LogFlags != dataplane.LogFlagSessionClose {
		t.Fatalf("v6 LogFlags=%d want %d", gotValV6.LogFlags, dataplane.LogFlagSessionClose)
	}
}
