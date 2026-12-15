package logging

import (
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
)

func TestParseEventFilterArgsZoneCollision19938(t *testing.T) {
	id123 := config.StableZoneID("lab123")
	id372 := config.StableZoneID("lab372")
	idZero := config.StableZoneID("dept5146")
	idTrust := config.StableZoneID("trust")

	if uint16(id123) != uint16(id372) || id123 == id372 {
		t.Fatalf("expected lab123 (%d) and lab372 (%d) to share low16 with distinct full IDs", id123, id372)
	}
	if uint16(idZero) != 0 {
		t.Fatalf("expected dept5146 (%d) to have low16 == 0", idZero)
	}

	zoneIDs := map[string]uint32{
		"lab123":   id123,
		"lab372":   id372,
		"dept5146": idZero,
		"trust":    idTrust,
	}
	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"lab123":   {Name: "lab123"},
		"lab372":   {Name: "lab372"},
		"dept5146": {Name: "dept5146"},
		"trust":    {Name: "trust"},
	}

	// Colliding low-16 zones arm ZoneAmbiguous16 + ZoneName.
	_, f123, err := ParseEventFilterArgsWithConfig([]string{"zone", "lab123"}, zoneIDs, true, cfg)
	if err != nil {
		t.Fatalf("lab123 parse error: %v", err)
	}
	if !f123.HasZone || f123.Zone != uint16(id123) || !f123.ZoneAmbiguous16 || f123.ZoneName != "lab123" {
		t.Fatalf("lab123 filter = %+v, want HasZone=true Zone=%d ZoneAmbiguous16=true ZoneName=lab123", f123, uint16(id123))
	}

	// Low-16 == 0 zone arms ZoneAmbiguous16 + ZoneName.
	_, fZero, err := ParseEventFilterArgsWithConfig([]string{"zone", "dept5146"}, zoneIDs, true, cfg)
	if err != nil {
		t.Fatalf("dept5146 parse error: %v", err)
	}
	if !fZero.HasZone || fZero.Zone != 0 || !fZero.ZoneAmbiguous16 || fZero.ZoneName != "dept5146" {
		t.Fatalf("dept5146 filter = %+v, want HasZone=true Zone=0 ZoneAmbiguous16=true ZoneName=dept5146", fZero)
	}

	// Non-colliding zone leaves ZoneAmbiguous16 false.
	_, fTrust, err := ParseEventFilterArgsWithConfig([]string{"zone", "trust"}, zoneIDs, true, cfg)
	if err != nil {
		t.Fatalf("trust parse error: %v", err)
	}
	if !fTrust.HasZone || fTrust.Zone != uint16(idTrust) || fTrust.ZoneAmbiguous16 || fTrust.ZoneName != "trust" {
		t.Fatalf("trust filter = %+v, want HasZone=true Zone=%d ZoneAmbiguous16=false ZoneName=trust", fTrust, uint16(idTrust))
	}

	// Unknown selector after a colliding named zone resets ambiguity cleanly.
	_, fUnk, err := ParseEventFilterArgsWithConfig([]string{"zone", "lab123", "zone", "unknown"}, zoneIDs, true, cfg)
	if err != nil {
		t.Fatalf("lab123->unknown parse error: %v", err)
	}
	if !fUnk.HasZone || fUnk.Zone != 0 || fUnk.ZoneAmbiguous16 || fUnk.ZoneName != "" {
		t.Fatalf("unknown filter = %+v, want HasZone=true Zone=0 ZoneAmbiguous16=false ZoneName=''", fUnk)
	}

	// Buffer matching: named lab123 matches only lab123, excludes lab372 and unnamed colliding row.
	eb := NewEventBuffer(16)
	eb.Add(EventRecord{Type: "SESSION_OPEN", SrcAddr: "lab123-row", InZone: uint16(id123), InZoneName: "lab123"})
	eb.Add(EventRecord{Type: "SESSION_OPEN", SrcAddr: "lab372-row", InZone: uint16(id372), InZoneName: "lab372"})
	eb.Add(EventRecord{Type: "SESSION_OPEN", SrcAddr: "unnamed-colliding", InZone: uint16(id123)})
	eb.Add(EventRecord{Type: "SESSION_OPEN", SrcAddr: "dept5146-row", InZone: 0, InZoneName: "dept5146"})
	eb.Add(EventRecord{Type: "POLICY_DENY", SrcAddr: "unassigned-z0", InZone: 0, OutZone: 0})

	got123 := eb.LatestFiltered(10, f123)
	if len(got123) != 1 || got123[0].SrcAddr != "lab123-row" {
		t.Fatalf("lab123 query returned %+v, want only lab123-row", got123)
	}

	gotZero := eb.LatestFiltered(10, fZero)
	if len(gotZero) != 1 || gotZero[0].SrcAddr != "dept5146-row" {
		t.Fatalf("dept5146 query returned %+v, want only dept5146-row", gotZero)
	}
}

func TestParseEventFilterArgsQuarantinedNoSurvivorFailsClosed19938(t *testing.T) {
	// Surviving zone shares low-16 wire ID (0x002a = 42) with two quarantined
	// zones that have NO surviving full-ID collider: one with zid <= 65535 and
	// one with zid > 65535. Both must fail closed and never match the unrelated
	// surviving zone's events.
	const wireID uint16 = 42
	survID := uint32(1<<16) | uint32(wireID)
	qLowID := uint32(wireID)                  // <= 65535 (legacy 16-bit arm in ResolveSessionZoneFilter)
	qHighID := uint32(2<<16) | uint32(wireID) // > 65535

	cfg := &config.Config{}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"surv":  {Name: "surv"},
		"qlow":  {Name: "qlow", DroppedEnforcementChild: true},
		"qhigh": {Name: "qhigh", DroppedEnforcementChild: true},
	}
	if config.ZoneQuarantineExcludedReason("qlow", cfg) == "" || config.ZoneQuarantineExcludedReason("qhigh", cfg) == "" {
		t.Fatal("test fixture requires qlow and qhigh to be quarantine-excluded")
	}
	zoneIDs := map[string]uint32{
		"surv":  survID,
		"qlow":  qLowID,
		"qhigh": qHighID,
	}

	eb := NewEventBuffer(8)
	eb.Add(EventRecord{Type: "SESSION_OPEN", SrcAddr: "surv-named", InZone: wireID, InZoneName: "surv"})
	eb.Add(EventRecord{Type: "SESSION_OPEN", SrcAddr: "surv-unnamed", InZone: wireID})

	for _, name := range []string{"qlow", "qhigh"} {
		_, f, err := ParseEventFilterArgsWithConfig([]string{"zone", name}, zoneIDs, true, cfg)
		if err != nil {
			t.Fatalf("ParseEventFilterArgsWithConfig(zone %s): %v", name, err)
		}
		if !f.HasZone || !f.ZoneAmbiguous16 || f.ZoneName != "" {
			t.Fatalf("quarantined %s filter = %+v, want HasZone=true ZoneAmbiguous16=true ZoneName=''", name, f)
		}
		if got := eb.LatestFiltered(10, f); len(got) != 0 {
			t.Fatalf("quarantined %s aliased surviving zone events: %+v", name, got)
		}
	}

	// Control: querying the surviving zone itself still matches its events.
	_, fSurv, err := ParseEventFilterArgsWithConfig([]string{"zone", "surv"}, zoneIDs, true, cfg)
	if err != nil {
		t.Fatalf("ParseEventFilterArgsWithConfig(zone surv): %v", err)
	}
	if got := eb.LatestFiltered(10, fSurv); len(got) != 2 {
		t.Fatalf("surv query returned %d events, want 2: %+v", len(got), got)
	}
}

func TestParseEventFilterArgsTypedErrors19939(t *testing.T) {
	_, _, err := ParseEventFilterArgs([]string{"zone", "trust"}, nil, false)
	if !errors.Is(err, ErrEventFilterZoneStateUnavailable) {
		t.Fatalf("missing apply error = %v, want ErrEventFilterZoneStateUnavailable", err)
	}
	for _, args := range [][]string{
		{"protocol", "tcpx"},
		{"zone", "missing"},
		{"zon", "trust"},
		{"0"},
		{"zone"},
	} {
		_, _, err := ParseEventFilterArgs(args, map[string]uint32{"trust": 1}, true)
		if !errors.Is(err, ErrEventFilterInvalid) {
			t.Fatalf("args %v error = %v, want ErrEventFilterInvalid", args, err)
		}
	}
}

func TestEventHistorySnapshotEviction19940(t *testing.T) {
	wrapped := NewEventBuffer(3)
	for i := 1; i <= 5; i++ {
		proto := "TCP"
		if i <= 2 {
			proto = "ICMP"
		}
		wrapped.Add(EventRecord{Type: "SESSION_OPEN", Protocol: proto, SrcAddr: "10.0.0.1:1"})
	}
	fresh := NewEventBuffer(3)
	for i := 0; i < 3; i++ {
		fresh.Add(EventRecord{Type: "SESSION_OPEN", Protocol: "TCP", SrcAddr: "10.0.0.1:1"})
	}

	ws := wrapped.LatestSnapshot(10)
	fs := fresh.LatestSnapshot(10)
	if !ws.HistoryTruncated || ws.EvictedTotal != 2 || ws.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped snapshot = %+v, want HistoryTruncated=true EvictedTotal=2 OldestRetainedSeq=3", ws)
	}
	if fs.HistoryTruncated || fs.EvictedTotal != 0 || fs.OldestRetainedSeq != 1 {
		t.Fatalf("fresh snapshot = %+v, want HistoryTruncated=false EvictedTotal=0 OldestRetainedSeq=1", fs)
	}
	if notice := FormatHistoryTruncatedNotice(ws); !strings.Contains(notice, "2 older records evicted") || !strings.Contains(notice, "oldest retained seq=3") {
		t.Fatalf("wrapped notice = %q", notice)
	}
	if notice := FormatHistoryTruncatedNotice(fs); notice != "" {
		t.Fatalf("fresh notice = %q, want empty", notice)
	}

	// Zero-row filtered query on wrapped ring still exposes truncation.
	wZero := wrapped.LatestFilteredSnapshot(10, EventFilter{Protocol: "ICMP", ProtocolNum: 1, HasProtocol: true})
	if len(wZero.Events) != 0 || !wZero.HistoryTruncated || wZero.EvictedTotal != 2 || wZero.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped 0-row filtered snapshot = %+v", wZero)
	}
}

func TestFormatEventDiagnosticsSanitization19942(t *testing.T) {
	rec := EventRecord{
		Type:         "BOOTSTRAP_IMPORT_FAILED",
		Reason:       "bad\x1b[31mconfig\nforged line",
		IngressIface: "st0.0\x1b[2J",
	}
	remote := FormatBootstrapEventText("12:00:00", rec)
	if !termsafe.DisplaySafe(remote) || strings.Contains(remote, "\n") || strings.Contains(remote, "->") {
		t.Fatalf("unsafe or flow-fabricated remote bootstrap line: %q", remote)
	}
	local := FormatLocalBootstrapEventText("2026-12-15T12:00:00", "fw1", rec)
	if !termsafe.DisplaySafe(local) || strings.Contains(local, "\n") || strings.Contains(local, "source-address=") {
		t.Fatalf("unsafe or flow-fabricated local bootstrap line: %q", local)
	}
	suffix := FormatEventDiagnosticSuffix(EventRecord{
		Type:         "POLICY_DENY",
		IngressIface: "st0.0",
		Reason:       "D11 inner-src-mismatch\x1b[0m",
	})
	if !termsafe.DisplaySafe(suffix) || !strings.Contains(suffix, "iface=st0.0") || !strings.Contains(suffix, "D11 inner-src-mismatch") {
		t.Fatalf("unexpected diagnostic suffix: %q", suffix)
	}
}
