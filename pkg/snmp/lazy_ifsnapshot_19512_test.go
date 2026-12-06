package snmp

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func decodeAnyResponseVarbinds19512(t *testing.T, resp []byte, isV3 bool) (errStatus int, vbs []v1VB) {
	t.Helper()
	tag, body, err := berDecodeHeader(resp)
	if err != nil || tag != tagSequence {
		t.Fatalf("resp outer SEQUENCE: tag=0x%02x err=%v", tag, err)
	}
	_, rest, err := berDecodeInteger(body) // version
	if err != nil {
		t.Fatalf("resp version: %v", err)
	}
	var pduBody []byte
	if isV3 {
		// msgGlobalData, msgSecurityParameters, scopedPDU
		_, rest, err = berDecodeTLV(rest)
		if err != nil {
			t.Fatalf("v3 globalData: %v", err)
		}
		_, rest, err = berDecodeTLV(rest)
		if err != nil {
			t.Fatalf("v3 secParams: %v", err)
		}
		sTag, scoped, err := berDecodeHeader(rest)
		if err != nil || sTag != tagSequence {
			t.Fatalf("v3 scopedPDU: tag=0x%02x err=%v", sTag, err)
		}
		_, scoped, err = berDecodeOctetString(scoped) // contextEngineID
		if err != nil {
			t.Fatalf("v3 contextEngineID: %v", err)
		}
		_, scoped, err = berDecodeOctetString(scoped) // contextName
		if err != nil {
			t.Fatalf("v3 contextName: %v", err)
		}
		pTag, pb, err := berDecodeHeader(scoped)
		if err != nil || pTag != pduGetResponse {
			t.Fatalf("v3 GetResponse: tag=0x%02x err=%v", pTag, err)
		}
		pduBody = pb
	} else {
		_, rest, err = berDecodeOctetString(rest) // community
		if err != nil {
			t.Fatalf("resp community: %v", err)
		}
		pTag, pb, err := berDecodeHeader(rest)
		if err != nil || pTag != pduGetResponse {
			t.Fatalf("GetResponse: tag=0x%02x err=%v", pTag, err)
		}
		pduBody = pb
	}
	_, pduRest, err := berDecodeInteger(pduBody) // request-id
	if err != nil {
		t.Fatalf("request-id: %v", err)
	}
	errStatus, pduRest, err = berDecodeInteger(pduRest)
	if err != nil {
		t.Fatalf("error-status: %v", err)
	}
	_, pduRest, err = berDecodeInteger(pduRest) // error-index
	if err != nil {
		t.Fatalf("error-index: %v", err)
	}
	return errStatus, decodeV1Varbinds(t, pduRest)
}

func berDecodeTLV(data []byte) ([]byte, []byte, error) {
	_, body, err := berDecodeHeader(data)
	if err != nil {
		return nil, nil, err
	}
	l, n, err := berDecodeLength(data[1:])
	if err != nil {
		return nil, nil, err
	}
	return body, data[1+n+l:], nil
}

// TestSystemGroupGetNextAndGetBulkAvoidIfData19512 pins the SNMP agent half of
// #19512: GETNEXT (v1, v2c, v3) and GETBULK (v2c, v3) over the system group
// (and probes past ifXTable) must NOT invoke ifDataFn, while walking off the
// end of system into ifNumber/ifTable transitions seamlessly in exact
// lexicographical order with at most one ifDataFn call per PDU (#4013).
func TestSystemGroupGetNextAndGetBulkAvoidIfData19512(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.SNMPConfig{
		Description: "xpf-19512",
		Contact:     "ops@example.invalid",
		Location:    "rack-1",
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
		V3Users: map[string]*config.SNMPv3User{
			"monitor": {
				Name:         "monitor",
				AuthProtocol: "sha256",
				AuthPassword: config.NewSecret("authpass1234"),
			},
		},
	}
	a := NewAgentWithPaths(cfg,
		filepath.Join(dir, "engineboots"),
		filepath.Join(dir, "engine-id"),
	)
	u := a.snapshotV3User("monitor")
	if u == nil {
		t.Fatal("v3 user monitor not initialized")
	}

	var ifDataCalls atomic.Int32
	ifaces := []IfData{
		{IfIndex: 7, IfDescr: "ge-0-0-7", OperStatus: 1, AdminStatus: 1},
		{IfIndex: 2, IfDescr: "ge-0-0-2", OperStatus: 1, AdminStatus: 1},
		{IfIndex: 11, IfDescr: "ge-0-0-11", OperStatus: 1, AdminStatus: 1},
	}
	a.SetIfDataFn(func() []IfData {
		ifDataCalls.Add(1)
		return ifaces
	})

	systemOIDs := [][]int{
		oidSysDescr,
		oidSysObjectID,
		oidSysUpTime,
		oidSysContact,
		oidSysName,
		oidSysLocation,
	}

	// 1. Walk the entire system group with GETNEXT across v1, v2c, and v3:
	// zero calls to ifDataFn.
	for _, proto := range []string{"v1", "v2c", "v3"} {
		t.Run("getnext_system_"+proto, func(t *testing.T) {
			ifDataCalls.Store(0)
			cur := []int{1, 3, 6, 1, 2, 1, 1}
			for step, wantOID := range systemOIDs {
				var resp []byte
				switch proto {
				case "v1":
					resp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", step+1, [][]int{cur}))
				case "v2c":
					resp = a.handlePacket(buildV2cGetNextRequest("public", step+1, [][]int{cur}))
				case "v3":
					req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
						a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, [][]int{cur})
					resp = a.handlePacket(req)
				}
				if resp == nil {
					t.Fatalf("%s step %d: nil response", proto, step)
				}
				errStatus, vbs := decodeAnyResponseVarbinds19512(t, resp, proto == "v3")
				if errStatus != errNoError || len(vbs) != 1 {
					t.Fatalf("%s step %d: errStatus=%d vbs=%d", proto, step, errStatus, len(vbs))
				}
				if !oidEqual(vbs[0].oid, wantOID) {
					t.Fatalf("%s step %d: got OID %s, want %s", proto, step, oidString(vbs[0].oid), oidString(wantOID))
				}
				cur = vbs[0].oid
			}
			if calls := ifDataCalls.Load(); calls != 0 {
				t.Fatalf("%s system-group GETNEXT walk invoked ifDataFn %d times, want 0", proto, calls)
			}

			// Probing past ifXTable (e.g., enterprise subtree) must also avoid ifDataFn.
			for _, pastOID := range [][]int{
				oidPastIfXTable,
				{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 19, 1},
				{1, 3, 6, 1, 4, 1, 2636, 3, 1},
			} {
				var resp []byte
				switch proto {
				case "v1":
					resp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", 99, [][]int{pastOID}))
				case "v2c":
					resp = a.handlePacket(buildV2cGetNextRequest("public", 99, [][]int{pastOID}))
				case "v3":
					req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
						a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, [][]int{pastOID})
					resp = a.handlePacket(req)
				}
				errStatus, vbs := decodeAnyResponseVarbinds19512(t, resp, proto == "v3")
				if proto == "v1" {
					if errStatus != errNoSuchName {
						t.Fatalf("v1 past-ifXTable(%s): errStatus=%d, want errNoSuchName", oidString(pastOID), errStatus)
					}
				} else {
					if errStatus != errNoError || len(vbs) != 1 || vbs[0].tag != tagEndOfMibView {
						t.Fatalf("%s past-ifXTable(%s): errStatus=%d vbs=%+v, want endOfMibView", proto, oidString(pastOID), errStatus, vbs)
					}
				}
			}
			if calls := ifDataCalls.Load(); calls != 0 {
				t.Fatalf("%s past-ifXTable GETNEXT invoked ifDataFn %d times, want 0", proto, calls)
			}

			// Walking off sysLocation.0 transitions seamlessly to ifNumber.0 (1 call)
			// and then to ifTable.ifIndex.<minIfIndex=2> (1 call).
			var toIfNumResp []byte
			switch proto {
			case "v1":
				toIfNumResp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", 100, [][]int{oidSysLocation}))
			case "v2c":
				toIfNumResp = a.handlePacket(buildV2cGetNextRequest("public", 100, [][]int{oidSysLocation}))
			case "v3":
				req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
					a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, [][]int{oidSysLocation})
				toIfNumResp = a.handlePacket(req)
			}
			errStatus, vbs := decodeAnyResponseVarbinds19512(t, toIfNumResp, proto == "v3")
			if errStatus != errNoError || len(vbs) != 1 || !oidEqual(vbs[0].oid, oidIfNumber) {
				t.Fatalf("%s GETNEXT(sysLocation.0): errStatus=%d vbs=%+v, want oidIfNumber", proto, errStatus, vbs)
			}
			if vbs[0].tag != tagInteger || !bytes.Equal(vbs[0].val, berEncodeIntegerValue(len(ifaces))) {
				t.Fatalf("%s GETNEXT(sysLocation.0) ifNumber.0 = tag 0x%x val %x, want INTEGER %d",
					proto, vbs[0].tag, vbs[0].val, len(ifaces))
			}
			if calls := ifDataCalls.Load(); calls != 1 {
				t.Fatalf("%s GETNEXT(sysLocation.0) invoked ifDataFn %d times, want 1", proto, calls)
			}

			ifDataCalls.Store(0)
			var toIfTableResp []byte
			switch proto {
			case "v1":
				toIfTableResp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", 101, [][]int{oidIfNumber}))
			case "v2c":
				toIfTableResp = a.handlePacket(buildV2cGetNextRequest("public", 101, [][]int{oidIfNumber}))
			case "v3":
				req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
					a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, [][]int{oidIfNumber})
				toIfTableResp = a.handlePacket(req)
			}
			errStatus, vbs = decodeAnyResponseVarbinds19512(t, toIfTableResp, proto == "v3")
			wantFirstIfIndex := []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2}
			if errStatus != errNoError || len(vbs) != 1 || !oidEqual(vbs[0].oid, wantFirstIfIndex) {
				t.Fatalf("%s GETNEXT(ifNumber.0): errStatus=%d vbs=%+v, want %s",
					proto, errStatus, vbs, oidString(wantFirstIfIndex))
			}
			if calls := ifDataCalls.Load(); calls != 1 {
				t.Fatalf("%s GETNEXT(ifNumber.0) invoked ifDataFn %d times, want 1", proto, calls)
			}
		})
	}

	// 2. GETBULK (v2c and v3) staying inside system group: zero ifDataFn calls.
	//    GETBULK spanning system -> ifNumber -> ifTable: exactly 1 ifDataFn call
	//    and exact lexicographical order (sorted IfIndex: 2, 7, 11).
	for _, isV3 := range []bool{false, true} {
		label := "v2c"
		if isV3 {
			label = "v3"
		}
		t.Run("getbulk_"+label, func(t *testing.T) {
			sendBulk := func(reqID, nonRep, maxRep int, oids [][]int) (int, []v1VB) {
				t.Helper()
				var resp []byte
				if isV3 {
					req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
						a.engineBoots, a.engineTime(), 1472, nil, pduGetBulkRequest, nonRep, maxRep, oids)
					resp = a.handlePacket(req)
				} else {
					resp = a.handlePacket(buildV2cGetBulkRequest("public", reqID, nonRep, maxRep, oids))
				}
				if resp == nil {
					t.Fatalf("%s GETBULK returned nil", label)
				}
				return decodeAnyResponseVarbinds19512(t, resp, isV3)
			}

			// All 6 system scalars only -> 0 ifDataFn calls.
			ifDataCalls.Store(0)
			errStatus, vbs := sendBulk(10, 0, len(systemOIDs), [][]int{{1, 3, 6, 1, 2, 1, 1}})
			if errStatus != errNoError || len(vbs) != len(systemOIDs) {
				t.Fatalf("%s system GETBULK: errStatus=%d len=%d, want %d", label, errStatus, len(vbs), len(systemOIDs))
			}
			for i, wantOID := range systemOIDs {
				if !oidEqual(vbs[i].oid, wantOID) {
					t.Fatalf("%s system GETBULK[%d] = %s, want %s", label, i, oidString(vbs[i].oid), oidString(wantOID))
				}
			}
			if calls := ifDataCalls.Load(); calls != 0 {
				t.Fatalf("%s system-only GETBULK invoked ifDataFn %d times, want 0", label, calls)
			}

			// Past-ifXTable GETBULK -> endOfMibView on every cell with 0 ifDataFn calls.
			ifDataCalls.Store(0)
			pastRoot := []int{1, 3, 6, 1, 4, 1}
			errStatus, vbs = sendBulk(11, 0, 5, [][]int{pastRoot})
			if errStatus != errNoError || len(vbs) != 5 {
				t.Fatalf("%s past-ifXTable GETBULK: errStatus=%d vbs=%+v", label, errStatus, vbs)
			}
			for i, vb := range vbs {
				if vb.tag != tagEndOfMibView || !oidEqual(vb.oid, pastRoot) {
					t.Fatalf("%s past-ifXTable GETBULK[%d] = oid %s tag 0x%x, want %s endOfMibView",
						label, i, oidString(vb.oid), vb.tag, oidString(pastRoot))
				}
			}
			if calls := ifDataCalls.Load(); calls != 0 {
				t.Fatalf("%s past-ifXTable GETBULK invoked ifDataFn %d times, want 0", label, calls)
			}

			// Crossing system -> ifNumber -> ifTable in ONE PDU: exact order & 1 ifDataFn call.
			ifDataCalls.Store(0)
			wantSpan := [][]int{
				oidSysDescr,
				oidSysObjectID,
				oidSysUpTime,
				oidSysContact,
				oidSysName,
				oidSysLocation,
				oidIfNumber,
				{1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2},
				{1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 7},
				{1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 11},
			}
			errStatus, vbs = sendBulk(12, 0, len(wantSpan), [][]int{{1, 3, 6, 1, 2, 1, 1}})
			if errStatus != errNoError || len(vbs) != len(wantSpan) {
				t.Fatalf("%s spanning GETBULK: errStatus=%d len=%d, want %d", label, errStatus, len(vbs), len(wantSpan))
			}
			for i, wantOID := range wantSpan {
				if !oidEqual(vbs[i].oid, wantOID) {
					t.Fatalf("%s spanning GETBULK[%d] = %s, want %s", label, i, oidString(vbs[i].oid), oidString(wantOID))
				}
			}
			if calls := ifDataCalls.Load(); calls != 1 {
				t.Fatalf("%s spanning GETBULK invoked ifDataFn %d times, want 1 (#4013)", label, calls)
			}
		})
	}
}

// TestOIDPastIfXTableStrictlyAfterMIBView19512 pins the ordering invariant
// behind findNextOIDSnap's fast paths: every OID in mibOIDs() (including large
// synthetic RETH ifIndexes) sorts strictly below oidPastIfXTable, and
// findNextOIDSnap agrees with the linear reference on every boundary probe.
func TestOIDPastIfXTableStrictlyAfterMIBView19512(t *testing.T) {
	for _, ifaces := range [][]IfData{
		nil,
		{{IfIndex: 1}, {IfIndex: 1<<24 + 99}},
	} {
		t.Run(fmt.Sprintf("ifaces=%d", len(ifaces)), func(t *testing.T) {
			a := agentWithIfaces(ifaces)
			view := a.newIfSnapshot().mibOIDs()
			for _, o := range view {
				if oidCompare(o, oidPastIfXTable) >= 0 {
					t.Fatalf("MIB OID %s does not sort strictly below oidPastIfXTable %s",
						oidString(o), oidString(oidPastIfXTable))
				}
			}
			extraProbes := [][]int{
				oidSysLocation,
				{1, 3, 6, 1, 2, 1, 1, 6, 1},
				{1, 3, 6, 1, 2, 1, 2},
				oidIfNumber,
				{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18},
				{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, 1<<24 + 99},
				{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, 1<<24 + 100},
				oidPastIfXTable,
				{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 19, 0},
				{1, 3, 6, 1, 4, 1},
			}
			for _, probe := range append(probeOIDs(view), extraProbes...) {
				got := a.findNextOIDSnap(probe, a.newIfSnapshot())
				want := linearFindNextReference(probe, ifaces)
				if oidString(got) != oidString(want) {
					t.Fatalf("findNextOIDSnap(%s) = %s, want %s",
						oidString(probe), oidString(got), oidString(want))
				}
			}
		})
	}
}

// TestZeroInterfaceGetNextWalk19512 verifies wire GETNEXT behavior across v1,
// v2c, and v3 when ifDataFn returns 0 interfaces: sysLocation.0 -> ifNumber.0=0
// and ifNumber.0 -> noSuchName (v1) / endOfMibView (v2c, v3).
func TestZeroInterfaceGetNextWalk19512(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.SNMPConfig{
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
		V3Users: map[string]*config.SNMPv3User{
			"monitor": {
				Name:         "monitor",
				AuthProtocol: "sha256",
				AuthPassword: config.NewSecret("authpass1234"),
			},
		},
	}
	a := NewAgentWithPaths(cfg,
		filepath.Join(dir, "engineboots"),
		filepath.Join(dir, "engine-id"),
	)
	u := a.snapshotV3User("monitor")
	if u == nil {
		t.Fatal("v3 user monitor not initialized")
	}
	var ifDataCalls atomic.Int32
	a.SetIfDataFn(func() []IfData {
		ifDataCalls.Add(1)
		return nil
	})

	for _, proto := range []string{"v1", "v2c", "v3"} {
		t.Run(proto, func(t *testing.T) {
			sendNext := func(reqID int, oid []int) (int, []v1VB) {
				t.Helper()
				var resp []byte
				switch proto {
				case "v1":
					resp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", reqID, [][]int{oid}))
				case "v2c":
					resp = a.handlePacket(buildV2cGetNextRequest("public", reqID, [][]int{oid}))
				case "v3":
					req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
						a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, [][]int{oid})
					resp = a.handlePacket(req)
				}
				if resp == nil {
					t.Fatalf("%s GETNEXT(%s) returned nil", proto, oidString(oid))
				}
				return decodeAnyResponseVarbinds19512(t, resp, proto == "v3")
			}

			ifDataCalls.Store(0)
			errStatus, vbs := sendNext(1, oidSysLocation)
			if errStatus != errNoError || len(vbs) != 1 || !oidEqual(vbs[0].oid, oidIfNumber) {
				t.Fatalf("%s GETNEXT(sysLocation.0): errStatus=%d vbs=%+v, want ifNumber.0", proto, errStatus, vbs)
			}
			if vbs[0].tag != tagInteger || !bytes.Equal(vbs[0].val, berEncodeIntegerValue(0)) {
				t.Fatalf("%s ifNumber.0 = tag 0x%x val %x, want INTEGER 0", proto, vbs[0].tag, vbs[0].val)
			}
			if calls := ifDataCalls.Load(); calls != 1 {
				t.Fatalf("%s GETNEXT(sysLocation.0) calls = %d, want 1", proto, calls)
			}

			ifDataCalls.Store(0)
			errStatus, vbs = sendNext(2, oidIfNumber)
			if proto == "v1" {
				if errStatus != errNoSuchName {
					t.Fatalf("v1 GETNEXT(ifNumber.0) with 0 ifaces: errStatus=%d, want errNoSuchName", errStatus)
				}
			} else {
				if errStatus != errNoError || len(vbs) != 1 || vbs[0].tag != tagEndOfMibView {
					t.Fatalf("%s GETNEXT(ifNumber.0) with 0 ifaces: errStatus=%d vbs=%+v, want endOfMibView",
						proto, errStatus, vbs)
				}
			}
			if calls := ifDataCalls.Load(); calls != 1 {
				t.Fatalf("%s GETNEXT(ifNumber.0) calls = %d, want 1", proto, calls)
			}
		})
	}
}

// TestV1GetNextMixedSystemAndIfTablePrewarms19512 verifies that #19512's lazy
// system-group fast path preserves the #19513 0 <= ifLastChange <= sysUpTime
// single-PDU invariant across v1/v2c/v3 mixed GETNEXT, mixed GETBULK, and
// spanning system->ifTable GETBULK PDUs, while keeping pure system-group
// GETNEXT/GETBULK at 0 ifDataFn calls.
func TestV1GetNextMixedSystemAndIfTablePrewarms19512(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.SNMPConfig{
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
		V3Users: map[string]*config.SNMPv3User{
			"monitor": {
				Name:         "monitor",
				AuthProtocol: "sha256",
				AuthPassword: config.NewSecret("authpass1234"),
			},
		},
	}
	a := NewAgentWithPaths(cfg,
		filepath.Join(dir, "engineboots"),
		filepath.Join(dir, "engine-id"),
	)
	u := a.snapshotV3User("monitor")
	if u == nil {
		t.Fatal("v3 user monitor not initialized")
	}
	var ifDataCalls atomic.Int32
	a.SetIfDataFn(func() []IfData {
		ifDataCalls.Add(1)
		time.Sleep(35 * time.Millisecond)
		return []IfData{{
			IfIndex:    42,
			IfDescr:    "ge-0-0-1",
			OperStatus: 2,
			LastChange: a.SysUpTime(),
		}}
	})

	// Pure system v1/v2c/v3 GETNEXT -> 0 ifDataFn calls.
	for _, proto := range []string{"v1", "v2c", "v3"} {
		var resp []byte
		switch proto {
		case "v1":
			resp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", 1, [][]int{oidSysObjectID}))
		case "v2c":
			resp = a.handlePacket(buildV2cGetNextRequest("public", 1, [][]int{oidSysObjectID}))
		case "v3":
			req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
				a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, [][]int{oidSysObjectID})
			resp = a.handlePacket(req)
		}
		if resp == nil {
			t.Fatalf("pure %s GETNEXT returned nil", proto)
		}
	}
	if calls := ifDataCalls.Load(); calls != 0 {
		t.Fatalf("pure system GETNEXT (v1/v2c/v3) called ifDataFn %d times, want 0", calls)
	}

	// Mixed GETNEXT(sysObjectID.0, ifLastChange.41) across v1, v2c, v3:
	// successors are (sysUpTime.0, ifLastChange.42), must satisfy 0 < ifLastChange <= sysUpTime.
	mixedOIDs := [][]int{oidSysObjectID, {1, 3, 6, 1, 2, 1, 2, 2, 1, 9, 41}}
	for _, proto := range []string{"v1", "v2c", "v3"} {
		ifDataCalls.Store(0)
		var resp []byte
		switch proto {
		case "v1":
			resp = a.handlePacket(buildV1Request(pduGetNextRequest, "public", 2, mixedOIDs))
		case "v2c":
			resp = a.handlePacket(buildV2cGetNextRequest("public", 2, mixedOIDs))
		case "v3":
			req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
				a.engineBoots, a.engineTime(), 1472, nil, pduGetNextRequest, 0, 0, mixedOIDs)
			resp = a.handlePacket(req)
		}
		if resp == nil {
			t.Fatalf("mixed %s GETNEXT returned nil", proto)
		}
		ticks := extractResponseTimeTicks19513(t, resp, proto == "v3")
		if len(ticks) != 2 || ticks[1] == 0 || ticks[1] > ticks[0] {
			t.Fatalf("mixed %s GETNEXT inversion: sysUpTime=%v ifLastChange=%v (ticks=%v)",
				proto, ticks[0], ticks[1], ticks)
		}
		if calls := ifDataCalls.Load(); calls != 1 {
			t.Fatalf("mixed %s GETNEXT called ifDataFn %d times, want 1", proto, calls)
		}
	}

	// Mixed GETBULK(nonRepeaters=1, maxRep=1, [sysObjectID.0, ifLastChange.41]) across v2c & v3.
	for _, isV3 := range []bool{false, true} {
		label := "v2c"
		if isV3 {
			label = "v3"
		}
		ifDataCalls.Store(0)
		var resp []byte
		if isV3 {
			req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
				a.engineBoots, a.engineTime(), 1472, nil, pduGetBulkRequest, 1, 1, mixedOIDs)
			resp = a.handlePacket(req)
		} else {
			resp = a.handlePacket(buildV2cGetBulkRequest("public", 3, 1, 1, mixedOIDs))
		}
		if resp == nil {
			t.Fatalf("mixed %s GETBULK returned nil", label)
		}
		ticks := extractResponseTimeTicks19513(t, resp, isV3)
		if len(ticks) != 2 || ticks[1] == 0 || ticks[1] > ticks[0] {
			t.Fatalf("mixed %s GETBULK inversion: sysUpTime=%v ifLastChange=%v (ticks=%v)",
				label, ticks[0], ticks[1], ticks)
		}
		if calls := ifDataCalls.Load(); calls != 1 {
			t.Fatalf("mixed %s GETBULK called ifDataFn %d times, want 1", label, calls)
		}
	}

	// Spanning GETBULK(nonRepeaters=0, maxRep=16, [1.3.6.1.2.1.1]) across v2c & v3:
	// emits sysUpTime.0 (varbind 2) BEFORE ifNumber.0 loads snap.get() and then
	// emits ifLastChange.42 (varbind 14). sysUpTime.0 must be refreshed after
	// snap.get() so 0 < ifLastChange <= sysUpTime holds in the same PDU.
	ifLastChange42 := []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 9, 42}
	for _, isV3 := range []bool{false, true} {
		label := "v2c"
		if isV3 {
			label = "v3"
		}
		ifDataCalls.Store(0)
		var resp []byte
		if isV3 {
			req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
				a.engineBoots, a.engineTime(), 1472, nil, pduGetBulkRequest, 0, 16, [][]int{{1, 3, 6, 1, 2, 1, 1}})
			resp = a.handlePacket(req)
		} else {
			resp = a.handlePacket(buildV2cGetBulkRequest("public", 4, 0, 16, [][]int{{1, 3, 6, 1, 2, 1, 1}}))
		}
		if resp == nil {
			t.Fatalf("spanning %s GETBULK returned nil", label)
		}
		errStatus, vbs := decodeAnyResponseVarbinds19512(t, resp, isV3)
		if errStatus != errNoError {
			t.Fatalf("spanning %s GETBULK errStatus=%d", label, errStatus)
		}
		var sysUp, ifLC uint32
		var sawUp, sawLC bool
		for _, vb := range vbs {
			if oidEqual(vb.oid, oidSysUpTime) {
				sysUp = decodeTimeTicks19513(t, vb.val)
				sawUp = true
			}
			if oidEqual(vb.oid, ifLastChange42) {
				ifLC = decodeTimeTicks19513(t, vb.val)
				sawLC = true
			}
		}
		if !sawUp || !sawLC {
			t.Fatalf("spanning %s GETBULK missing sysUpTime (%v) or ifLastChange.42 (%v)", label, sawUp, sawLC)
		}
		if ifLC == 0 || ifLC > sysUp {
			t.Fatalf("spanning %s GETBULK inversion: sysUpTime=%d ifLastChange=%d", label, sysUp, ifLC)
		}
		if calls := ifDataCalls.Load(); calls != 1 {
			t.Fatalf("spanning %s GETBULK called ifDataFn %d times, want 1", label, calls)
		}
	}
}
