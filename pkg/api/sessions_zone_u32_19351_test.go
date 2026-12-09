// #19351: REST /api/v1/security/sessions?zone=<u32>, peerSessionsRequest
// fan-out, and /api/v1/security/events?zone=<u32> must support full 32-bit
// StableZoneID values (> 65535 since #16557), reject unknown >65535 values
// with HTTP 400, guard low-16==0 against wildcard widening, and prevent
// cross-matching between surviving zones sharing low 16 bits.
//
// FAIL-ON-REVERT:
//   - Restoring queryUint16Strict in buildSessionQuery turns
//     TestRESTSessionsZoneStableIDOver65535AndCollision_19351 RED (HTTP 400).
//   - Restoring ParseUint(..., 10, 16) in peerSessionsRequest silently drops
//     req.Zone to 0 (wildcard) and turns TestRESTPeerSessionsRequestPreservesU32Zone_19351 RED.
//   - Restoring ParseUint(..., 10, 16) in parseEventZoneFilter turns
//     TestRESTEventsZoneStableIDOver65535AndCollision_19351 RED (HTTP 400).
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/logging"
)

type restZoneSessionDP19351 struct {
	*dataplane.Manager
	result *dataplane.ApplyResult
	v4     map[dataplane.SessionKey]dataplane.SessionValue
	v6     map[dataplane.SessionKeyV6]dataplane.SessionValueV6
}

func (d *restZoneSessionDP19351) IsLoaded() bool { return true }
func (d *restZoneSessionDP19351) LastApplyResult() *dataplane.ApplyResult {
	if d.result == nil {
		return nil
	}
	return d.result.Clone()
}
func (d *restZoneSessionDP19351) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	for k, v := range d.v4 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}
func (d *restZoneSessionDP19351) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	for k, v := range d.v6 {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func findLow16CollidingZonePairAPI19351(t *testing.T) (nameA string, idA uint32, nameB string, idB uint32) {
	t.Helper()
	seen := make(map[uint16]struct {
		name string
		id   uint32
	})
	for i := 0; i < 200000; i++ {
		name := fmt.Sprintf("zapi19351-%d", i)
		id := config.StableZoneID(name)
		if id <= 65535 || uint16(id) == 0 {
			continue
		}
		low := uint16(id)
		if prev, ok := seen[low]; ok && prev.id != id {
			return prev.name, prev.id, name, id
		}
		seen[low] = struct {
			name string
			id   uint32
		}{name: name, id: id}
	}
	t.Fatal("failed to find low-16 colliding StableZoneID pair")
	return "", 0, "", 0
}

func newRESTZoneServer19351(t *testing.T, dp *restZoneSessionDP19351, zones map[string]*config.ZoneConfig, ifaces map[string]*config.InterfaceConfig, lookup func(string) (int, error)) *Server {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "rest19351"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	cfg := store.ActiveConfig()
	cfg.Security.Zones = zones
	if ifaces != nil {
		cfg.Interfaces.Interfaces = ifaces
	}
	return &Server{
		store:         store,
		dp:            dp,
		ifindexByName: lookup,
	}
}

func decodeRESTSessions19351(t *testing.T, body []byte) SessionListResponse {
	t.Helper()
	var resp struct {
		Success bool                `json:"success"`
		Data    SessionListResponse `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode sessions response: %v; body=%s", err, body)
	}
	return resp.Data
}

func TestRESTPeerSessionsRequestPreservesU32Zone_19351(t *testing.T) {
	trustID := config.StableZoneID("trust")
	if trustID <= 65535 {
		t.Fatalf("premise broken: trustID=%d", trustID)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?include_peer=true&zone="+strconv.FormatUint(uint64(trustID), 10), nil)
	got := peerSessionsRequest(r)
	if got.Zone != trustID {
		t.Fatalf("peerSessionsRequest Zone = %d, want full u32 %d (ParseUint 16-bit silently zeroed it to wildcard!)", got.Zone, trustID)
	}
}

func TestRESTSessionsZoneStableIDOver65535AndCollision_19351(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	dmzID := config.StableZoneID("dmz")
	nameA, idA, nameB, idB := findLow16CollidingZonePairAPI19351(t)
	const zeroLow16ID uint32 = 0x0002_0000

	dp := &restZoneSessionDP19351{
		Manager: dataplane.New(),
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"trust":   trustID,
				"untrust": untrustID,
				"dmz":     dmzID,
				nameA:     idA,
				nameB:     idB,
				"zero16":  zeroLow16ID,
			},
		},
		v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}

	addPair := func(octet byte, inZ, outZ uint16, inIf, fibIf uint32) {
		dp.v4[dataplane.SessionKey{
			SrcIP:    [4]byte{10, 2, 0, octet},
			DstIP:    [4]byte{198, 51, 100, octet},
			SrcPort:  ntohs(10000 + uint16(octet)),
			DstPort:  ntohs(443),
			Protocol: 6,
		}] = dataplane.SessionValue{
			State:          dataplane.SessStateEstablished,
			IngressZone:    inZ,
			EgressZone:     outZ,
			IngressIfindex: inIf,
			FibIfindex:     fibIf,
		}
		dp.v6[dataplane.SessionKeyV6{
			SrcIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, octet},
			DstIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, octet},
			SrcPort:  ntohs(20000 + uint16(octet)),
			DstPort:  ntohs(443),
			Protocol: 6,
		}] = dataplane.SessionValueV6{
			State:          dataplane.SessStateEstablished,
			IngressZone:    inZ,
			EgressZone:     outZ,
			IngressIfindex: inIf,
			FibIfindex:     fibIf,
		}
	}

	addPair(1, uint16(trustID), uint16(untrustID), 0, 0)
	addPair(2, uint16(dmzID), uint16(untrustID), 0, 0)
	addPair(3, uint16(idA), uint16(untrustID), 10, 12) // nameA
	addPair(4, uint16(idB), uint16(untrustID), 11, 12) // nameB
	addPair(5, uint16(idA), uint16(untrustID), 0, 0)   // ambiguous colliding
	addPair(6, 0, 0, 0, 0)                             // unassigned zone 0
	addPair(7, 0, uint16(untrustID), 14, 12)           // corroborated zero16

	ifaces := map[string]*config.InterfaceConfig{
		"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		"ge-0/0/4": {Name: "ge-0/0/4", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
	}
	lookup := func(name string) (int, error) {
		switch name {
		case "ge-0-0-0", "ge-0/0/0":
			return 10, nil
		case "ge-0-0-1", "ge-0/0/1":
			return 11, nil
		case "ge-0-0-2", "ge-0/0/2":
			return 12, nil
		case "ge-0-0-4", "ge-0/0/4":
			return 14, nil
		default:
			return 0, fmt.Errorf("unknown iface %s", name)
		}
	}
	s := newRESTZoneServer19351(t, dp, map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust", Interfaces: []string{"ge-0/0/2.0"}},
		"dmz":     {Name: "dmz"},
		nameA:     {Name: nameA, Interfaces: []string{"ge-0/0/0.0"}},
		nameB:     {Name: nameB, Interfaces: []string{"ge-0/0/1.0"}},
		"zero16":  {Name: "zero16", Interfaces: []string{"ge-0/0/4.0"}},
	}, ifaces, lookup)

	// Real u32 StableZoneID > 65535 returns only trust v4+v6 rows.
	rr := httptest.NewRecorder()
	s.sessionsHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?zone="+strconv.FormatUint(uint64(trustID), 10), nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /sessions?zone=trust(%d) status=%d body=%s", trustID, rr.Code, rr.Body.String())
	}
	list := decodeRESTSessions19351(t, rr.Body.Bytes())
	if list.Total != 2 || len(list.Sessions) != 2 {
		t.Fatalf("GET /sessions?zone=trust: total=%d len=%d, want 2/2", list.Total, len(list.Sessions))
	}
	for _, se := range list.Sessions {
		if se.SrcAddr != "10.2.0.1" && se.SrcAddr != "2001:db8:0:2::1" {
			t.Fatalf("GET /sessions?zone=trust returned wrong tuple SrcAddr=%q", se.SrcAddr)
		}
	}

	// Colliding low-16 zones do not cross-match and fail closed on unattributable row.
	rrA := httptest.NewRecorder()
	s.sessionsHandler(rrA, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?zone="+strconv.FormatUint(uint64(idA), 10), nil))
	if rrA.Code != http.StatusOK {
		t.Fatalf("GET /sessions?zone=%s status=%d body=%s", nameA, rrA.Code, rrA.Body.String())
	}
	if listA := decodeRESTSessions19351(t, rrA.Body.Bytes()); listA.Total != 2 {
		t.Fatalf("GET /sessions?zone=%s total=%d, want 2", nameA, listA.Total)
	}

	rrB := httptest.NewRecorder()
	s.sessionsHandler(rrB, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?zone="+strconv.FormatUint(uint64(idB), 10), nil))
	if rrB.Code != http.StatusOK {
		t.Fatalf("GET /sessions?zone=%s status=%d body=%s", nameB, rrB.Code, rrB.Body.String())
	}
	if listB := decodeRESTSessions19351(t, rrB.Body.Bytes()); listB.Total != 2 {
		t.Fatalf("GET /sessions?zone=%s total=%d, want 2", nameB, listB.Total)
	}

	// Low-16==0 returns only corroborated zero16 rows, never unassigned or unrelated zones.
	rrZ := httptest.NewRecorder()
	s.sessionsHandler(rrZ, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?zone="+strconv.FormatUint(uint64(zeroLow16ID), 10), nil))
	if rrZ.Code != http.StatusOK {
		t.Fatalf("GET /sessions?zone=zero16 status=%d body=%s", rrZ.Code, rrZ.Body.String())
	}
	if listZ := decodeRESTSessions19351(t, rrZ.Body.Bytes()); listZ.Total != 2 {
		t.Fatalf("GET /sessions?zone=zero16 total=%d, want 2", listZ.Total)
	}

	// Unknown >65535 (including low-16 alias of trust, 65536, reserved) must HTTP 400.
	for _, bad := range []uint32{trustID ^ 0x0001_0000, 65536, 65537, config.ZoneIDReservedMin} {
		rrBad := httptest.NewRecorder()
		s.sessionsHandler(rrBad, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?zone="+strconv.FormatUint(uint64(bad), 10), nil))
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("GET /sessions?zone=%d status=%d, want 400", bad, rrBad.Code)
		}
	}
}

func TestRESTEventsZoneStableIDOver65535AndCollision_19351(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	nameA, idA, nameB, idB := findLow16CollidingZonePairAPI19351(t)
	const zeroLow16ID uint32 = 0x0002_0000

	dp := &restZoneSessionDP19351{
		Manager: dataplane.New(),
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"trust":   trustID,
				"untrust": untrustID,
				nameA:     idA,
				nameB:     idB,
				"zero16":  zeroLow16ID,
			},
		},
	}
	eb := logging.NewEventBuffer(32)
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.1:1", InZone: uint16(trustID), OutZone: uint16(untrustID), InZoneName: "trust", OutZoneName: "untrust"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.2:1", InZone: uint16(idA), OutZone: uint16(untrustID), InZoneName: nameA, OutZoneName: "untrust"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.3:1", InZone: uint16(idB), OutZone: uint16(untrustID), InZoneName: nameB, OutZoneName: "untrust"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.4:1", InZone: uint16(idA), OutZone: uint16(untrustID)}) // unlabelled colliding
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", SrcAddr: "10.3.0.5:1", InZone: 0, OutZone: 0})                            // unassigned zone 0
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.3.0.6:1", InZone: 0, OutZone: uint16(untrustID), InZoneName: "zero16", OutZoneName: "untrust"})

	s := newRESTZoneServer19351(t, dp, map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
		nameA:     {Name: nameA},
		nameB:     {Name: nameB},
		"zero16":  {Name: "zero16"},
	}, nil, nil)
	s.eventBuf = eb

	// Real u32 StableZoneID > 65535 returns only trust event.
	rrT := httptest.NewRecorder()
	s.eventsHandler(rrT, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?zone="+strconv.FormatUint(uint64(trustID), 10), nil))
	if rrT.Code != http.StatusOK {
		t.Fatalf("GET /events?zone=trust(%d) status=%d body=%s", trustID, rrT.Code, rrT.Body.String())
	}
	if evs := decodeEvents(t, rrT.Body.Bytes()); len(evs) != 1 || evs[0].SrcAddr != "10.3.0.1:1" {
		t.Fatalf("GET /events?zone=trust = %+v, want only 10.3.0.1:1", evs)
	}

	// Colliding low-16 zones do not cross-match and unlabelled fails closed.
	rrA := httptest.NewRecorder()
	s.eventsHandler(rrA, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?zone="+strconv.FormatUint(uint64(idA), 10), nil))
	if rrA.Code != http.StatusOK {
		t.Fatalf("GET /events?zone=%s status=%d", nameA, rrA.Code)
	}
	if evs := decodeEvents(t, rrA.Body.Bytes()); len(evs) != 1 || evs[0].SrcAddr != "10.3.0.2:1" {
		t.Fatalf("GET /events?zone=%s = %+v, want only 10.3.0.2:1", nameA, evs)
	}

	// Low-16==0 matches only zero16 event, never unassigned zone-0 row.
	rrZ := httptest.NewRecorder()
	s.eventsHandler(rrZ, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?zone="+strconv.FormatUint(uint64(zeroLow16ID), 10), nil))
	if rrZ.Code != http.StatusOK {
		t.Fatalf("GET /events?zone=zero16 status=%d", rrZ.Code)
	}
	if evs := decodeEvents(t, rrZ.Body.Bytes()); len(evs) != 1 || evs[0].SrcAddr != "10.3.0.6:1" {
		t.Fatalf("GET /events?zone=zero16 = %+v, want only 10.3.0.6:1", evs)
	}

	// Unknown >65535 rejected with HTTP 400.
	for _, bad := range []uint32{trustID ^ 0x0001_0000, 65536, 65537, config.ZoneIDReservedMin} {
		rrBad := httptest.NewRecorder()
		s.eventsHandler(rrBad, httptest.NewRequest(http.MethodGet, "/api/v1/security/events?zone="+strconv.FormatUint(uint64(bad), 10), nil))
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("GET /events?zone=%d status=%d, want 400", bad, rrBad.Code)
		}
	}
}
