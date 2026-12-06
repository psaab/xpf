package cli

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

func buildPolicyDenyFrame19248(inZone, outZone uint16, srcIP, dstIP string) []byte {
	data := make([]byte, 144)
	binary.LittleEndian.PutUint64(data[0:8], uint64(time.Now().UnixNano()))
	copy(data[8:12], net.ParseIP(srcIP).To4())
	copy(data[24:28], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(data[40:42], 40001)
	binary.BigEndian.PutUint16(data[42:44], 443)
	binary.LittleEndian.PutUint32(data[44:48], 7)
	binary.LittleEndian.PutUint16(data[48:50], inZone)
	binary.LittleEndian.PutUint16(data[50:52], outZone)
	data[52] = 3 // POLICY_DENY
	data[53] = 6 // TCP
	data[54] = 0 // deny
	data[55] = 2 // AF_INET
	data[134] = 5
	return data
}

// TestMonitorPacketDropFromZoneMatchesWideStableZoneID19248 exercises the full
// wire -> EventReader (populated via syslogZoneNameMap) -> EventBuffer ->
// `monitor security packet-drop from-zone trust` and `show security log` path
// with real u32 config.StableZoneID values (#19248).
func TestMonitorPacketDropFromZoneMatchesWideStableZoneID19248(t *testing.T) {
	if config.StableZoneID("trust") <= 0xffff || config.StableZoneID("untrust") <= 0xffff {
		t.Fatalf("premise broken: StableZoneID(trust)=%d untrust=%d",
			config.StableZoneID("trust"), config.StableZoneID("untrust"))
	}
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}

	eb := logging.NewEventBuffer(16)
	er := logging.NewEventReader(nil, eb)
	er.SetZoneNames(syslogZoneNameMap(cfg))
	er.SetPolicyNames(map[uint32]string{7: "deny-web"})

	c := &CLI{eventBuf: eb, eventReader: er}
	done := make(chan error, 1)
	out := captureStdout(t, func() {
		go func() {
			done <- c.handleMonitorSecurityPacketDrop([]string{"from-zone", "trust", "count", "1"})
		}()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			c.cmdMu.Lock()
			ready := c.cmdCancel != nil
			c.cmdMu.Unlock()
			if ready {
				break
			}
			time.Sleep(time.Millisecond)
		}

		// First drop from untrust must be filtered out; second from trust must match.
		er.ProcessRawEvent(buildPolicyDenyFrame19248(
			uint16(config.StableZoneID("untrust")),
			uint16(config.StableZoneID("trust")),
			"10.0.9.1", "10.0.1.9",
		))
		er.ProcessRawEvent(buildPolicyDenyFrame19248(
			uint16(config.StableZoneID("trust")),
			uint16(config.StableZoneID("untrust")),
			"10.0.1.5", "10.0.2.7",
		))

		select {
		case err := <-done:
			if err != nil {
				t.Errorf("handleMonitorSecurityPacketDrop: %v", err)
			}
		case <-time.After(5 * time.Second):
			c.cmdMu.Lock()
			if c.cmdCancel != nil {
				c.cmdCancel()
			}
			c.cmdMu.Unlock()
			<-done
			t.Errorf("monitor security packet-drop from-zone trust timed out waiting for trust drop")
		}
	})

	if strings.Contains(out, "10.0.9.1") {
		t.Fatalf("from-zone trust unexpectedly emitted untrust drop:\n%s", out)
	}
	if !strings.Contains(out, "10.0.1.5:40001-->10.0.2.7:443") {
		t.Fatalf("from-zone trust did not emit trust drop:\n%s", out)
	}

	// Confirm `show security log` also renders the resolved zone names rather than numeric IDs.
	var showErr error
	logOut := captureStdout(t, func() { showErr = c.showSecurityLog(nil) })
	if showErr != nil {
		t.Fatalf("showSecurityLog: %v", showErr)
	}
	if !strings.Contains(logOut, `source-zone-name="trust"`) ||
		!strings.Contains(logOut, `destination-zone-name="untrust"`) {
		t.Fatalf("showSecurityLog missing resolved zone names:\n%s", logOut)
	}
}
