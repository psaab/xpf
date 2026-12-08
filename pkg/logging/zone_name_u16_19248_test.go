package logging

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func buildRTFlowFrame19248(eventType uint8, inZone, outZone uint16, srcIP, dstIP string) []byte {
	data := make([]byte, rawEventExtSize)
	binary.LittleEndian.PutUint64(data[0:8], 1_700_000_000_000_000_000)
	copy(data[8:12], net.ParseIP(srcIP).To4())
	copy(data[24:28], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(data[40:42], 41234)
	binary.BigEndian.PutUint16(data[42:44], 443)
	binary.LittleEndian.PutUint32(data[44:48], 42)
	binary.LittleEndian.PutUint16(data[48:50], inZone)
	binary.LittleEndian.PutUint16(data[50:52], outZone)
	data[52] = eventType
	data[53] = 6 // TCP
	if eventType == eventTypePolicyDeny {
		data[54] = actionDeny
		data[134] = closeReasonPolicy
	} else {
		data[54] = 0
		data[rawEventLogSyslogOffset] = 1
	}
	data[55] = addrFamilyInet
	return data
}

func readLenStr19248(t *testing.T, buf []byte, off int) (string, int) {
	t.Helper()
	if off >= len(buf) {
		t.Fatalf("binary record truncated at offset %d (len %d)", off, len(buf))
	}
	n := int(buf[off])
	if off+1+n > len(buf) {
		t.Fatalf("binary record string len %d overflows at offset %d (len %d)", n, off, len(buf))
	}
	return string(buf[off+1 : off+1+n]), off + 1 + n
}

// TestProcessRawEventResolvesWideStableZoneIDs19248 is the #19248 acceptance
// test: since #16557 widened StableZoneID to u32 while RT_FLOW wire frames
// still carry the truncated low-16 bits, installing config.SyslogZoneNames(cfg)
// and feeding a wire frame carrying uint16(StableZoneID(name)) must resolve
// InZoneName/OutZoneName to the configured zone names across buffer, callback,
// slog, standard syslog, structured syslog, and binary sinks.
func TestProcessRawEventResolvesWideStableZoneIDs19248(t *testing.T) {
	zoneNames := []string{"trust", "untrust", "dmz", "mgmt", "wan", "lan"}
	cfg := &config.Config{}
	cfg.Security.Zones = make(map[string]*config.ZoneConfig, len(zoneNames))
	for _, z := range zoneNames {
		if id := config.StableZoneID(z); id <= 0xffff {
			t.Fatalf("premise broken: StableZoneID(%q)=%d <= 65535", z, id)
		}
		cfg.Security.Zones[z] = &config.ZoneConfig{Name: z}
	}

	eb := NewEventBuffer(16)
	er := NewEventReader(nil, eb)
	er.SetZoneNames(config.SyslogZoneNames(cfg))
	er.SetPolicyNames(map[uint32]string{42: "allow-web"})

	slogBuf := captureDebugLogs(t)
	var cbRec EventRecord
	er.AddCallback(func(rec EventRecord, _ []byte) {
		cbRec = rec
	})

	inZone16 := uint16(config.StableZoneID("trust"))
	outZone16 := uint16(config.StableZoneID("untrust"))
	frame := buildRTFlowFrame19248(eventTypeSessionOpen, inZone16, outZone16, "10.0.1.5", "10.0.2.7")
	if !er.ProcessRawEvent(frame) {
		t.Fatal("ProcessRawEvent returned false")
	}

	// Buffer & callback records.
	recs := eb.Latest(1)
	if len(recs) != 1 {
		t.Fatalf("buffer count = %d, want 1", len(recs))
	}
	for label, rec := range map[string]EventRecord{"buffer": recs[0], "callback": cbRec} {
		if rec.InZone != inZone16 || rec.OutZone != outZone16 {
			t.Errorf("%s raw zones = (%d, %d), want (%d, %d)", label, rec.InZone, rec.OutZone, inZone16, outZone16)
		}
		if rec.InZoneName != "trust" || rec.OutZoneName != "untrust" {
			t.Errorf("%s zone names = (%q, %q), want (\"trust\", \"untrust\")", label, rec.InZoneName, rec.OutZoneName)
		}
	}

	// Standard RT_FLOW syslog line.
	std := formatSyslogMsg(cbRec)
	if !strings.Contains(std, "zone=trust->untrust") {
		t.Errorf("standard syslog missing zone=trust->untrust: %s", std)
	}

	// Structured RT_FLOW line.
	structured := formatStructuredMsg(cbRec, 6)
	if !strings.Contains(structured, `source-zone-name="trust"`) ||
		!strings.Contains(structured, `destination-zone-name="untrust"`) {
		t.Errorf("structured syslog missing resolved zone names: %s", structured)
	}

	// Slog line.
	slogOut := slogBuf.String()
	if !strings.Contains(slogOut, "ingress_zone=trust") || !strings.Contains(slogOut, "egress_zone=untrust") {
		t.Errorf("slog output missing resolved zone names: %s", slogOut)
	}

	// Binary log record variable strings.
	var evt rawEvent
	if !parseRawEvent(frame, &evt) {
		t.Fatal("parseRawEvent failed")
	}
	bin := formatBinaryRecord(&evt, &cbRec, SyslogInfo, 0)
	binIn, off := readLenStr19248(t, bin, binaryLogHeaderSize)
	binOut, _ := readLenStr19248(t, bin, off)
	if binIn != "trust" || binOut != "untrust" {
		t.Errorf("binary record zone names = (%q, %q), want (\"trust\", \"untrust\")", binIn, binOut)
	}

	// Verify all six standard zones resolve through ProcessRawEvent.
	for _, z := range zoneNames {
		f := buildRTFlowFrame19248(eventTypePolicyDeny, uint16(config.StableZoneID(z)), outZone16, "10.0.1.5", "10.0.2.7")
		if !er.ProcessRawEvent(f) {
			t.Fatalf("ProcessRawEvent(%q) returned false", z)
		}
		if cbRec.InZoneName != z {
			t.Errorf("zone %q: InZoneName = %q, want %q", z, cbRec.InZoneName, z)
		}
	}
}

// findLow16CollidingZonePair finds two distinct real zone names whose u32
// StableZoneIDs differ (so neither is u32-quarantined) but share the same
// nonzero low 16 bits.
func findLow16CollidingZonePair19248(t *testing.T) (string, string, uint16) {
	t.Helper()
	seen := make(map[uint16]string, 1024)
	for i := 0; i < 100_000; i++ {
		name := fmt.Sprintf("z19248_%d", i)
		id := config.StableZoneID(name)
		low := uint16(id)
		if low == 0 {
			continue
		}
		if prev, ok := seen[low]; ok && config.StableZoneID(prev) != id {
			return prev, name, low
		}
		seen[low] = name
	}
	t.Fatal("could not find a low-16 colliding zone pair")
	return "", "", 0
}

// TestResolveZoneNameLow16CollisionFailsClosedDeterministically19248 pins the
// fail-closed low-16 collision contract: when two distinct u32 zone IDs share
// the same low 16 bits, resolveZoneName must deterministically fall back to
// the numeric low-16 ID across repeated map constructions (never randomly pick
// a winner in map-iteration order), while full u32 ZoneName still resolves
// each ID accurately. Removing one colliding zone restores name resolution.
func TestResolveZoneNameLow16CollisionFailsClosedDeterministically19248(t *testing.T) {
	zA, zB, low := findLow16CollidingZonePair19248(t)
	idA := config.StableZoneID(zA)
	idB := config.StableZoneID(zB)
	trustID := config.StableZoneID("trust")
	if uint16(trustID) == low {
		t.Fatalf("unexpected test collision with trust low16=%d", low)
	}

	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		zA:      {Name: zA},
		zB:      {Name: zB},
		"trust": {Name: "trust"},
	}

	wantNumeric := fmt.Sprintf("%d", low)
	er := NewEventReader(nil, NewEventBuffer(8))
	for iter := 0; iter < 50; iter++ {
		er.SetZoneNames(config.SyslogZoneNames(cfg))
		if got := er.resolveZoneName(low); got != wantNumeric {
			t.Fatalf("iter %d: colliding low16 %d resolved to %q, want fail-closed numeric %q", iter, low, got, wantNumeric)
		}
		if got := er.ZoneName(idA); got != zA {
			t.Fatalf("iter %d: full u32 ZoneName(%d) = %q, want %q", iter, idA, got, zA)
		}
		if got := er.ZoneName(idB); got != zB {
			t.Fatalf("iter %d: full u32 ZoneName(%d) = %q, want %q", iter, idB, got, zB)
		}
		if got := er.resolveZoneName(uint16(trustID)); got != "trust" {
			t.Fatalf("iter %d: unrelated trust resolved to %q, want \"trust\"", iter, got)
		}
	}

	// Also cover a <=0xffff ID colliding with a >0xffff ID having the same low 16 bits,
	// plus a 3-way low-16 collision.
	for iter := 0; iter < 50; iter++ {
		er.SetZoneNames(map[uint32]string{
			42:              "small",
			0x00010000 | 42: "big1",
			0x00020000 | 42: "big2",
			trustID:         "trust",
		})
		if got := er.resolveZoneName(42); got != "42" {
			t.Fatalf("iter %d: small+big collision resolved to %q, want \"42\"", iter, got)
		}
		if got := er.ZoneName(42); got != "small" {
			t.Fatalf("iter %d: exact u32 ZoneName(42) = %q, want \"small\"", iter, got)
		}
		if got := er.ZoneName(0x00010000 | 42); got != "big1" {
			t.Fatalf("iter %d: exact u32 ZoneName(big1) = %q, want \"big1\"", iter, got)
		}
	}

	// Removing one of the colliding zones makes the remaining zone unambiguous.
	delete(cfg.Security.Zones, zB)
	er.SetZoneNames(config.SyslogZoneNames(cfg))
	if got := er.resolveZoneName(low); got != zA {
		t.Fatalf("after removing %q: resolveZoneName(%d) = %q, want %q", zB, low, got, zA)
	}
}

// TestResolveZoneNameZeroAndLow16ZeroGuard19248 verifies that wire zone 0
// ("no zone / unassigned") retains its numeric "0" rendering and can never be
// hijacked by a >0xffff zone ID whose low 16 bits happen to be 0.
func TestResolveZoneNameZeroAndLow16ZeroGuard19248(t *testing.T) {
	const highZeroID uint32 = 0x00010000
	trustID := config.StableZoneID("trust")

	eb := NewEventBuffer(8)
	er := NewEventReader(nil, eb)

	// Empty reader fallback.
	if got := er.resolveZoneName(0); got != "0" {
		t.Fatalf("empty reader resolveZoneName(0) = %q, want \"0\"", got)
	}
	if got := er.resolveZoneName(77); got != "77" {
		t.Fatalf("empty reader resolveZoneName(77) = %q, want \"77\"", got)
	}

	// A >0xffff zone with low-16 == 0 must not claim wire zone 0.
	er.SetZoneNames(map[uint32]string{
		highZeroID: "low-zero-zone",
		trustID:    "trust",
	})
	frame := buildRTFlowFrame19248(eventTypePolicyDeny, 0, uint16(trustID), "10.0.1.5", "10.0.2.7")
	if !er.ProcessRawEvent(frame) {
		t.Fatal("ProcessRawEvent returned false")
	}
	recs := eb.Latest(1)
	if len(recs) != 1 {
		t.Fatalf("buffer count = %d, want 1", len(recs))
	}
	if recs[0].InZoneName != "0" {
		t.Fatalf("wire zone 0 was hijacked: InZoneName = %q, want \"0\"", recs[0].InZoneName)
	}
	if recs[0].OutZoneName != "trust" {
		t.Fatalf("OutZoneName = %q, want \"trust\"", recs[0].OutZoneName)
	}
	if got := er.ZoneName(highZeroID); got != "low-zero-zone" {
		t.Fatalf("full u32 ZoneName(0x10000) = %q, want \"low-zero-zone\"", got)
	}

	// Explicit key 0 + highZeroID is also blocked deterministically.
	for iter := 0; iter < 30; iter++ {
		er.SetZoneNames(map[uint32]string{
			0:          "explicit-zero",
			highZeroID: "low-zero-zone",
		})
		if got := er.resolveZoneName(0); got != "0" {
			t.Fatalf("iter %d: resolveZoneName(0) = %q, want \"0\"", iter, got)
		}
	}

	// SetZoneNames(nil) clears both maps cleanly.
	er.SetZoneNames(nil)
	if got := er.resolveZoneName(uint16(trustID)); got != fmt.Sprintf("%d", uint16(trustID)) {
		t.Fatalf("after SetZoneNames(nil): resolveZoneName = %q, want numeric", got)
	}
}

// TestResolveZoneNameDirectLow16AndU32Survivor19248 checks backward
// compatibility for small u16 IDs, survivor resolution for u32 StableZoneID
// collisions (zzq17760/zzq8100), and defensive snapshotting of the input map.
func TestResolveZoneNameDirectLow16AndU32Survivor19248(t *testing.T) {
	er := NewEventReader(nil, NewEventBuffer(8))

	// Direct small IDs (<= 0xffff).
	input := map[uint32]string{1: "trust", 2: "untrust"}
	er.SetZoneNames(input)
	// Mutating caller map after SetZoneNames must not affect EventReader.
	input[1] = "mutated"
	input[3] = "injected"
	if got := er.resolveZoneName(1); got != "trust" {
		t.Fatalf("direct ID 1 = %q, want \"trust\"", got)
	}
	if got := er.ZoneName(1); got != "trust" {
		t.Fatalf("full ZoneName(1) = %q, want \"trust\" (caller map mutation leaked)", got)
	}
	if got := er.resolveZoneName(3); got != "3" {
		t.Fatalf("injected ID 3 = %q, want \"3\"", got)
	}

	// Full u32 StableZoneID collision pair: SyslogZoneNames keeps only the
	// survivor zzq17760, so low-16 wire resolution names the survivor.
	if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
		t.Fatal("premise broken: zzq17760/zzq8100 no longer share StableZoneID")
	}
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"zzq17760": {Name: "zzq17760"},
		"zzq8100":  {Name: "zzq8100"},
	}
	er.SetZoneNames(config.SyslogZoneNames(cfg))
	survLow := uint16(config.StableZoneID("zzq17760"))
	if got := er.resolveZoneName(survLow); got != "zzq17760" {
		t.Fatalf("u32 collision survivor low16 %d = %q, want \"zzq17760\"", survLow, got)
	}
}
