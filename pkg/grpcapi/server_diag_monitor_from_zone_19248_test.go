package grpcapi

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
)

func buildPolicyDenyFrameGRPC19248(inZone, outZone uint16, srcIP, dstIP string) []byte {
	data := make([]byte, 144)
	binary.LittleEndian.PutUint64(data[0:8], uint64(time.Now().UnixNano()))
	copy(data[8:12], net.ParseIP(srcIP).To4())
	copy(data[24:28], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(data[40:42], 40002)
	binary.BigEndian.PutUint16(data[42:44], 443)
	binary.LittleEndian.PutUint32(data[44:48], 9)
	binary.LittleEndian.PutUint16(data[48:50], inZone)
	binary.LittleEndian.PutUint16(data[50:52], outZone)
	data[52] = 3 // POLICY_DENY
	data[53] = 6 // TCP
	data[54] = 0 // deny
	data[55] = 2 // AF_INET
	data[134] = 5
	return data
}

// TestMonitorPacketDropAndGetEventsFromZoneWideStableZoneID19248 pins the
// gRPC MonitorPacketDrop (FromZone="trust") and GetEvents path end-to-end
// from a wire RT_FLOW frame carrying uint16(config.StableZoneID(name)) (#19248).
func TestMonitorPacketDropAndGetEventsFromZoneWideStableZoneID19248(t *testing.T) {
	store := packetDropTestStore(t)
	cfg := store.ActiveConfig()
	if cfg == nil {
		t.Fatal("active config is nil")
	}

	eb := logging.NewEventBuffer(16)
	er := logging.NewEventReader(nil, eb)
	er.SetZoneNames(config.SyslogZoneNames(cfg))
	er.SetPolicyNames(map[uint32]string{9: "deny-trust"})

	s := &Server{store: store, eventBuf: eb}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream := &lockedPacketDropStream15227{ctx: ctx}
	done := make(chan error, 1)
	go func() {
		done <- s.MonitorPacketDrop(&pb.MonitorPacketDropRequest{
			Node:     "local",
			FromZone: "trust",
			Count:    1,
		}, stream)
	}()

	deadline := time.Now().Add(5 * time.Second)
	subscribed := false
	for time.Now().Before(deadline) {
		if len(stream.lines()) > 0 {
			subscribed = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !subscribed {
		t.Fatal("MonitorPacketDrop never opened the stream")
	}

	// Untrust drop must be skipped; trust drop must match FromZone="trust".
	er.ProcessRawEvent(buildPolicyDenyFrameGRPC19248(
		uint16(config.StableZoneID("untrust")),
		uint16(config.StableZoneID("trust")),
		"10.0.9.1", "10.0.1.9",
	))
	er.ProcessRawEvent(buildPolicyDenyFrameGRPC19248(
		uint16(config.StableZoneID("trust")),
		uint16(config.StableZoneID("untrust")),
		"10.0.1.5", "10.0.2.7",
	))

	if err := <-done; err != nil {
		t.Fatalf("MonitorPacketDrop(FromZone=trust): %v", err)
	}
	joined := strings.Join(stream.lines(), "\n")
	if strings.Contains(joined, "10.0.9.1") {
		t.Fatalf("FromZone=trust unexpectedly matched untrust drop:\n%s", joined)
	}
	if !strings.Contains(joined, "10.0.1.5:40002-->10.0.2.7:443") {
		t.Fatalf("FromZone=trust did not match trust drop:\n%s", joined)
	}

	resp, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Limit: 10})
	if err != nil {
		t.Fatalf("GetEvents: %v", err)
	}
	if len(resp.Events) != 2 {
		t.Fatalf("GetEvents count = %d, want 2", len(resp.Events))
	}
	// Latest first: trust -> untrust is index 0, untrust -> trust is index 1.
	if resp.Events[0].IngressZoneName != "trust" || resp.Events[0].EgressZoneName != "untrust" {
		t.Errorf("GetEvents[0] zones = (%q, %q), want (\"trust\", \"untrust\")",
			resp.Events[0].IngressZoneName, resp.Events[0].EgressZoneName)
	}
	if resp.Events[1].IngressZoneName != "untrust" || resp.Events[1].EgressZoneName != "trust" {
		t.Errorf("GetEvents[1] zones = (%q, %q), want (\"untrust\", \"trust\")",
			resp.Events[1].IngressZoneName, resp.Events[1].EgressZoneName)
	}
}
