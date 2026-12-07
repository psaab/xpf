package snmp

import (
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func ifTableOID19458(col, idx int) []int {
	return append(append([]int{}, oidIfTablePrefix...), col, idx)
}

func ifXTableOID19458(col, idx int) []int {
	return append(append([]int{}, oidIfXTablePrefix...), col, idx)
}

func sampleMixedIfData19458() []IfData {
	return []IfData{
		{
			IfIndex: 5, IfDescr: "ge-0-0-2", IfType: 6, IfMtu: 1500, IfSpeed: ^uint32(0),
			AdminStatus: 1, OperStatus: 1, LastChange: 100,
			InOctets: 5000, InUcastPkts: 50, InNonUcastPkts: 5, InErrors: 1, InDiscards: 2, InUnknownProtos: 0,
			OutOctets: 6000, OutUcastPkts: 60, OutNonUcastPkts: 0, OutErrors: 3, OutDiscards: 4,
			IfName: "ge-0-0-2", InMulticastPkts: 5, HCInOctets: 5000, HCInUcastPkts: 50,
			HCOutOctets: 6000, HCOutUcastPkts: 60, IfHighSpeed: 10000, IfAlias: "parent-nic",
		},
		{
			IfIndex: 10, IfDescr: "ge-0-0-2.80", IfType: 6, IfMtu: 1500, IfSpeed: ^uint32(0),
			AdminStatus: 1, OperStatus: 1, LastChange: 200,
			// Populate non-zero fields even with CountersUnavailable=true to prove
			// none of them can ever leak through GET, GETNEXT, or GETBULK.
			InOctets: 99, InUcastPkts: 9, InNonUcastPkts: 1, InErrors: 1, InDiscards: 1, InUnknownProtos: 1,
			OutOctets: 88, OutUcastPkts: 8, OutNonUcastPkts: 1, OutErrors: 1, OutDiscards: 1,
			IfName: "ge-0-0-2.80", InMulticastPkts: 1, InBroadcastPkts: 1, OutMulticastPkts: 1, OutBroadcastPkts: 1,
			HCInOctets: 99, HCInUcastPkts: 9, HCOutOctets: 88, HCOutUcastPkts: 8,
			IfHighSpeed: 10000, IfAlias: "vlan-child",
			CountersUnavailable: true,
		},
		{
			IfIndex: 12, IfDescr: "fxp0", IfType: 6, IfMtu: 1500, IfSpeed: 1_000_000_000,
			AdminStatus: 1, OperStatus: 1, LastChange: 300,
			InOctets: 1200, InUcastPkts: 12, InNonUcastPkts: 2, InErrors: 0, InDiscards: 0, InUnknownProtos: 0,
			OutOctets: 1400, OutUcastPkts: 14, OutNonUcastPkts: 0, OutErrors: 0, OutDiscards: 0,
			IfName: "fxp0", InMulticastPkts: 2, HCInOctets: 1200, HCInUcastPkts: 12,
			HCOutOctets: 1400, HCOutUcastPkts: 14, IfHighSpeed: 1000, IfAlias: "mgmt",
		},
	}
}

func newV2cAgent19458(t *testing.T, ifDataFn func() []IfData) *Agent {
	t.Helper()
	dir := t.TempDir()
	a := NewAgentWithPaths(&config.SNMPConfig{
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
	}, filepath.Join(dir, "boots"), filepath.Join(dir, "eid"))
	a.SetIfDataFn(ifDataFn)
	return a
}

// #19458: rows marked CountersUnavailable must omit traffic/error/discard
// counter columns (GET -> noSuchInstance; GETNEXT/GETBULK skip cleanly with no
// walk loops) while preserving identity, status, speed, and ifNumber.
func TestIfCountersUnavailableV2cGetAndWalk19458(t *testing.T) {
	a := newV2cAgent19458(t, sampleMixedIfData19458)

	// Hardcoded RFC 2863 counter column sets (independent of production
	// isIfTableCounterColumn / isIfXTableCounterColumn helpers).
	wantIfTableCounterCols := []int{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	wantIfXTableCounterCols := []int{2, 3, 4, 5, 6, 7, 10, 11}
	wantIfTableCounterSet := make(map[int]bool, len(wantIfTableCounterCols))
	for _, c := range wantIfTableCounterCols {
		wantIfTableCounterSet[c] = true
	}
	wantIfXTableCounterSet := make(map[int]bool, len(wantIfXTableCounterCols))
	for _, c := range wantIfXTableCounterCols {
		wantIfXTableCounterSet[c] = true
	}

	// ifNumber still counts all 3 rows (the VLAN sub-interface row exists).
	resp := a.handlePacket(buildV2cGetRequest("public", 1, oidIfNumber))
	errStatus, vbList := v2cResponseVBList(t, resp)
	if errStatus != errNoError {
		t.Fatalf("GET ifNumber error-status = %d, want 0", errStatus)
	}
	vbs := decodeVarbindsFull(t, vbList)
	if len(vbs) != 1 || vbs[0].valTag != tagInteger {
		t.Fatalf("GET ifNumber = %+v, want INTEGER", vbs)
	}
	if val, tag := a.getOIDValue(oidIfNumber); tag != tagInteger || len(val) != 1 || val[0] != 3 {
		t.Fatalf("getOIDValue(ifNumber) = (%v, 0x%02x), want ([3], INTEGER)", val, tag)
	}

	// Non-counter identity/status/speed columns remain served on the VLAN child (idx 10).
	for _, col := range []int{1, 2, 3, 4, 5, 7, 8, 9} {
		oid := ifTableOID19458(col, 10)
		resp := a.handlePacket(buildV2cGetRequest("public", 10+col, oid))
		errStatus, vbList := v2cResponseVBList(t, resp)
		if errStatus != errNoError {
			t.Fatalf("GET ifTable.%d.10 error-status = %d, want 0", col, errStatus)
		}
		vbs := decodeVarbindsFull(t, vbList)
		if len(vbs) != 1 || vbs[0].valTag == tagNoSuchInstance || vbs[0].valTag == tagNoSuchObject {
			t.Fatalf("GET ifTable.%d.10 unexpectedly absent: %+v", col, vbs)
		}
	}
	for _, col := range []int{1, 15, 18} {
		oid := ifXTableOID19458(col, 10)
		resp := a.handlePacket(buildV2cGetRequest("public", 40+col, oid))
		errStatus, vbList := v2cResponseVBList(t, resp)
		if errStatus != errNoError {
			t.Fatalf("GET ifXTable.%d.10 error-status = %d, want 0", col, errStatus)
		}
		vbs := decodeVarbindsFull(t, vbList)
		if len(vbs) != 1 || vbs[0].valTag == tagNoSuchInstance || vbs[0].valTag == tagNoSuchObject {
			t.Fatalf("GET ifXTable.%d.10 unexpectedly absent: %+v", col, vbs)
		}
	}

	// Every traffic/error/discard counter column returns noSuchInstance on idx 10,
	// while parent (idx 5) and mgmt (idx 12) remain served.
	for _, col := range wantIfTableCounterCols {
		oid := ifTableOID19458(col, 10)
		resp := a.handlePacket(buildV2cGetRequest("public", 100+col, oid))
		errStatus, vbList := v2cResponseVBList(t, resp)
		if errStatus != errNoError {
			t.Fatalf("GET ifTable.%d.10 error-status = %d, want 0", col, errStatus)
		}
		vbs := decodeVarbindsFull(t, vbList)
		if len(vbs) != 1 || vbs[0].valTag != tagNoSuchInstance {
			t.Fatalf("GET ifTable.%d.10 = %+v, want noSuchInstance (0x81)", col, vbs)
		}
		for _, okIdx := range []int{5, 12} {
			resp := a.handlePacket(buildV2cGetRequest("public", 200+col*10+okIdx, ifTableOID19458(col, okIdx)))
			_, vbList := v2cResponseVBList(t, resp)
			vbs := decodeVarbindsFull(t, vbList)
			if len(vbs) != 1 || vbs[0].valTag != tagCounter32 {
				t.Fatalf("CONTROL GET ifTable.%d.%d = %+v, want Counter32", col, okIdx, vbs)
			}
		}
	}
	for _, col := range wantIfXTableCounterCols {
		oid := ifXTableOID19458(col, 10)
		resp := a.handlePacket(buildV2cGetRequest("public", 300+col, oid))
		errStatus, vbList := v2cResponseVBList(t, resp)
		if errStatus != errNoError {
			t.Fatalf("GET ifXTable.%d.10 error-status = %d, want 0", col, errStatus)
		}
		vbs := decodeVarbindsFull(t, vbList)
		if len(vbs) != 1 || vbs[0].valTag != tagNoSuchInstance {
			t.Fatalf("GET ifXTable.%d.10 = %+v, want noSuchInstance (0x81)", col, vbs)
		}
		wantTag := byte(tagCounter32)
		if col == 6 || col == 7 || col == 10 || col == 11 {
			wantTag = tagCounter64
		}
		for _, okIdx := range []int{5, 12} {
			resp := a.handlePacket(buildV2cGetRequest("public", 400+col*10+okIdx, ifXTableOID19458(col, okIdx)))
			_, vbList := v2cResponseVBList(t, resp)
			vbs := decodeVarbindsFull(t, vbList)
			if len(vbs) != 1 || vbs[0].valTag != wantTag {
				t.Fatalf("CONTROL GET ifXTable.%d.%d = %+v, want tag 0x%02x", col, okIdx, vbs, wantTag)
			}
		}
	}

	// Full v2c GETNEXT walk over the entire MIB: strictly increasing, no loops,
	// zero counter cells or Counter32/Counter64 tags for idx 10, all identity
	// cells present for idx 10.
	cur := []int{1, 3, 6, 1, 2, 1}
	seen := make(map[string]bool)
	walked := 0
	for steps := 0; steps < 500; steps++ {
		resp := a.handlePacket(buildV2cGetNextRequest("public", 1000+steps, [][]int{cur}))
		errStatus, vbList := v2cResponseVBList(t, resp)
		if errStatus != errNoError {
			t.Fatalf("GETNEXT step %d error-status = %d", steps, errStatus)
		}
		vbs := decodeVarbindsFull(t, vbList)
		if len(vbs) != 1 {
			t.Fatalf("GETNEXT step %d got %d varbinds, want 1", steps, len(vbs))
		}
		if vbs[0].valTag == tagEndOfMibView {
			break
		}
		if oidCompare(vbs[0].oid, cur) <= 0 {
			t.Fatalf("GETNEXT walk did not strictly advance: %v -> %v", cur, vbs[0].oid)
		}
		if vbs[0].valTag == tagNoSuchInstance || vbs[0].valTag == tagNoSuchObject {
			t.Fatalf("GETNEXT walk emitted exception tag 0x%02x for %v", vbs[0].valTag, vbs[0].oid)
		}
		if len(vbs[0].oid) == len(oidIfTablePrefix)+2 && oidHasPrefix(vbs[0].oid, oidIfTablePrefix) {
			col, idx := vbs[0].oid[len(oidIfTablePrefix)], vbs[0].oid[len(oidIfTablePrefix)+1]
			if idx == 10 && (wantIfTableCounterSet[col] || vbs[0].valTag == tagCounter32 || vbs[0].valTag == tagCounter64) {
				t.Fatalf("GETNEXT walk leaked suppressed ifTable counter col %d (tag 0x%02x) for idx 10", col, vbs[0].valTag)
			}
		}
		if len(vbs[0].oid) == len(oidIfXTablePrefix)+2 && oidHasPrefix(vbs[0].oid, oidIfXTablePrefix) {
			col, idx := vbs[0].oid[len(oidIfXTablePrefix)], vbs[0].oid[len(oidIfXTablePrefix)+1]
			if idx == 10 && (wantIfXTableCounterSet[col] || vbs[0].valTag == tagCounter32 || vbs[0].valTag == tagCounter64) {
				t.Fatalf("GETNEXT walk leaked suppressed ifXTable counter col %d (tag 0x%02x) for idx 10", col, vbs[0].valTag)
			}
		}
		seen[oidString(vbs[0].oid)] = true
		cur = vbs[0].oid
		walked++
		if steps == 499 {
			t.Fatal("GETNEXT walk did not terminate within 500 steps")
		}
	}
	if walked == 0 {
		t.Fatal("GETNEXT walk returned zero OIDs")
	}
	for _, mustSee := range [][]int{
		ifTableOID19458(2, 10),   // ifDescr.10
		ifTableOID19458(8, 10),   // ifOperStatus.10
		ifTableOID19458(9, 10),   // ifLastChange.10
		ifTableOID19458(10, 5),   // ifInOctets.5
		ifTableOID19458(10, 12),  // ifInOctets.12
		ifXTableOID19458(1, 10),  // ifName.10
		ifXTableOID19458(6, 5),   // ifHCInOctets.5
		ifXTableOID19458(6, 12),  // ifHCInOctets.12
		ifXTableOID19458(15, 10), // ifHighSpeed.10
		ifXTableOID19458(18, 10), // ifAlias.10
	} {
		if !seen[oidString(mustSee)] {
			t.Errorf("GETNEXT walk missed expected OID %v", mustSee)
		}
	}

	// v2c GETBULK with 3 repeaters (ifDescr, ifInOctets, ifHCInOctets):
	// ifDescr walks 5 -> 10 -> 12; ifInOctets & ifHCInOctets walk 5 -> 12 -> next col.
	reqBulk := buildV2cGetBulkRequest("public", 2000, 0, 3, [][]int{
		append(append([]int{}, oidIfTablePrefix...), 2),  // ifDescr
		append(append([]int{}, oidIfTablePrefix...), 10), // ifInOctets
		append(append([]int{}, oidIfXTablePrefix...), 6), // ifHCInOctets
	})
	respBulk := a.handlePacket(reqBulk)
	errStatus, vbList = v2cResponseVBList(t, respBulk)
	if errStatus != errNoError {
		t.Fatalf("GETBULK error-status = %d, want 0", errStatus)
	}
	bulkVBs := decodeVarbindsFull(t, vbList)
	if len(bulkVBs) != 9 {
		t.Fatalf("GETBULK returned %d varbinds, want 9", len(bulkVBs))
	}
	wantOIDs := [][]int{
		// rep 0
		ifTableOID19458(2, 5),
		ifTableOID19458(10, 5),
		ifXTableOID19458(6, 5),
		// rep 1: ifDescr lands on idx 10, counters skip idx 10 and land on idx 12
		ifTableOID19458(2, 10),
		ifTableOID19458(10, 12),
		ifXTableOID19458(6, 12),
		// rep 2: ifDescr lands on idx 12, counters advance to next counter column idx 5
		ifTableOID19458(2, 12),
		ifTableOID19458(11, 5),
		ifXTableOID19458(7, 5),
	}
	for i, want := range wantOIDs {
		if !oidEqual(bulkVBs[i].oid, want) {
			t.Errorf("GETBULK vb[%d] OID = %v, want %v", i, bulkVBs[i].oid, want)
		}
	}
}

// #19458: SNMPv3 GET returns noSuchInstance for suppressed child counters and
// GETNEXT/GETBULK skip cleanly over them.
func TestIfCountersUnavailableV3GetNextAndBulk19458(t *testing.T) {
	a, engineID, authKey := newTimelinessAgent(t, 5, 1000)
	a.SetIfDataFn(sampleMixedIfData19458)

	// GET suppressed ifHCInOctets.10 -> noSuchInstance.
	pkt := buildV3ContextRequest(t, "sha", "tuser", engineID, authKey, 5, 1000, nil, ifXTableOID19458(6, 10))
	a.lastPacket = pkt
	resp := driveV3(t, a, pkt)
	errStatus, vbList := v3ResponseVBList(t, resp)
	if errStatus != errNoError {
		t.Fatalf("v3 GET ifHCInOctets.10 error-status = %d, want 0", errStatus)
	}
	vbs := decodeVarbindsFull(t, vbList)
	if len(vbs) != 1 || vbs[0].valTag != tagNoSuchInstance {
		t.Fatalf("v3 GET ifHCInOctets.10 = %+v, want noSuchInstance", vbs)
	}

	// GET non-counter ifDescr.10 -> OctetString "ge-0-0-2.80".
	pkt = buildV3ContextRequest(t, "sha", "tuser", engineID, authKey, 5, 1001, nil, ifTableOID19458(2, 10))
	a.lastPacket = pkt
	resp = driveV3(t, a, pkt)
	_, vbList = v3ResponseVBList(t, resp)
	vbs = decodeVarbindsFull(t, vbList)
	if len(vbs) != 1 || vbs[0].valTag != tagOctetString {
		t.Fatalf("v3 GET ifDescr.10 = %+v, want OctetString", vbs)
	}
	if val, tag := a.getOIDValue(ifTableOID19458(2, 10)); tag != tagOctetString || string(val) != "ge-0-0-2.80" {
		t.Fatalf("getOIDValue(ifDescr.10) = (%q, 0x%02x), want ge-0-0-2.80", val, tag)
	}

	// GETNEXT from ifInOctets.5 skips .10 and lands on ifInOctets.12.
	pkt = buildV3ContextRequestNext(t, "sha", "tuser", engineID, authKey, 5, 1002, nil, ifTableOID19458(10, 5))
	a.lastPacket = pkt
	resp = driveV3(t, a, pkt)
	_, vbList = v3ResponseVBList(t, resp)
	vbs = decodeVarbindsFull(t, vbList)
	if len(vbs) != 1 || !oidEqual(vbs[0].oid, ifTableOID19458(10, 12)) || vbs[0].valTag != tagCounter32 {
		t.Fatalf("v3 GETNEXT ifInOctets.5 = %+v, want ifInOctets.12 Counter32", vbs)
	}

	// GETBULK over ifHCInOctets returns .5 then .12 (skipping .10).
	pkt = buildV3GetBulkRequest(t, "sha", "tuser", engineID, authKey, 5, 1003, 4096, 0, 2, [][]int{
		append(append([]int{}, oidIfXTablePrefix...), 6),
	})
	a.lastPacket = pkt
	resp = driveV3(t, a, pkt)
	_, vbList = v3ResponseVBList(t, resp)
	vbs = decodeVarbindsFull(t, vbList)
	if len(vbs) != 2 || !oidEqual(vbs[0].oid, ifXTableOID19458(6, 5)) || !oidEqual(vbs[1].oid, ifXTableOID19458(6, 12)) {
		t.Fatalf("v3 GETBULK ifHCInOctets = %+v, want .5 then .12", vbs)
	}
}

// #19458: SNMPv1 GET returns noSuchName for suppressed child counters (ifTable
// and ifXTable) and a full SNMPv1 GETNEXT walk across mixed rows cleanly skips
// both suppressed counter cells and Counter64 columns.
func TestIfCountersUnavailableV1GetAndGetNext19458(t *testing.T) {
	a := newV2cAgent19458(t, sampleMixedIfData19458)

	// v1 GET ifInOctets.10 and ifInMulticastPkts.10 -> noSuchName.
	for i, oid := range [][]int{ifTableOID19458(10, 10), ifXTableOID19458(2, 10)} {
		resp := a.handlePacket(buildV1Request(pduGetRequest, "public", 1+i, [][]int{oid}))
		errStatus, errIdx, _ := decodeV1Response(t, resp)
		if errStatus != errNoSuchName || errIdx != 1 {
			t.Fatalf("v1 GET %v = (err=%d idx=%d), want (noSuchName, 1)", oid, errStatus, errIdx)
		}
	}

	// v1 GET ifDescr.10 -> succeeds.
	resp := a.handlePacket(buildV1Request(pduGetRequest, "public", 10, [][]int{ifTableOID19458(2, 10)}))
	errStatus, _, vbs := decodeV1Response(t, resp)
	if errStatus != errNoError || len(vbs) != 1 || string(vbs[0].val) != "ge-0-0-2.80" {
		t.Fatalf("v1 GET ifDescr.10 = (err=%d vbs=%+v), want ge-0-0-2.80", errStatus, vbs)
	}

	// Full v1 GETNEXT walk from ifTable root through end of MIB: exercises
	// findNextV1OIDSnap's Counter64-skip loop across suppressed & unsuppressed rows.
	cur := []int{1, 3, 6, 1, 2, 1, 2}
	var walked [][]int
	for steps := 0; steps < 500; steps++ {
		resp := a.handlePacket(buildV1Request(pduGetNextRequest, "public", 100+steps, [][]int{cur}))
		errStatus, _, vbs := decodeV1Response(t, resp)
		if errStatus == errNoSuchName {
			break
		}
		if errStatus != errNoError || len(vbs) != 1 {
			t.Fatalf("v1 GETNEXT step %d = (err=%d vbs=%+v), want single varbind", steps, errStatus, vbs)
		}
		if oidCompare(vbs[0].oid, cur) <= 0 {
			t.Fatalf("v1 GETNEXT walk did not strictly advance: %v -> %v", cur, vbs[0].oid)
		}
		if vbs[0].tag == tagCounter64 {
			t.Fatalf("v1 GETNEXT walk emitted Counter64 for %v", vbs[0].oid)
		}
		if len(vbs[0].oid) >= 2 && vbs[0].oid[len(vbs[0].oid)-1] == 10 && vbs[0].tag == tagCounter32 {
			t.Fatalf("v1 GETNEXT walk leaked Counter32 for suppressed idx 10 at %v", vbs[0].oid)
		}
		walked = append(walked, vbs[0].oid)
		cur = vbs[0].oid
		if steps == 499 {
			t.Fatal("v1 GETNEXT walk did not terminate within 500 steps")
		}
	}
	// Assert exact Counter64-skip transition across ifXTable col 5 -> col 15:
	// ifXTable.5.5 -> ifXTable.5.12 -> ifXTable.15.5 -> ifXTable.15.10.
	wantSeq := [][]int{
		ifXTableOID19458(5, 5),
		ifXTableOID19458(5, 12),
		ifXTableOID19458(15, 5),
		ifXTableOID19458(15, 10),
	}
	pos := -1
	for i := range walked {
		if oidEqual(walked[i], wantSeq[0]) {
			pos = i
			break
		}
	}
	if pos < 0 || pos+len(wantSeq) > len(walked) {
		t.Fatalf("v1 walk missing expected ifXTable.5.5 -> 15.10 sequence: walked %d OIDs", len(walked))
	}
	for j, want := range wantSeq {
		if !oidEqual(walked[pos+j], want) {
			t.Fatalf("v1 walk[%d] = %v, want %v", pos+j, walked[pos+j], want)
		}
	}
}

// #19458 edge case: when every row in the table has CountersUnavailable=true,
// wire-level v2c GET returns noSuchInstance, GETNEXT jumps cleanly across the
// empty counter columns directly to ifName / ifHighSpeed / ifAlias and
// terminates at endOfMibView, and GETBULK advances cleanly with no loops.
func TestIfCountersUnavailableAllRowsUnavailableWalk19458(t *testing.T) {
	a := newV2cAgent19458(t, func() []IfData {
		return []IfData{
			{IfIndex: 10, IfDescr: "ge-0-0-2.50", IfName: "ge-0-0-2.50", IfType: 6, AdminStatus: 1, OperStatus: 1, IfHighSpeed: 10000, CountersUnavailable: true},
			{IfIndex: 11, IfDescr: "ge-0-0-2.80", IfName: "ge-0-0-2.80", IfType: 6, AdminStatus: 1, OperStatus: 1, IfHighSpeed: 10000, CountersUnavailable: true},
		}
	})

	// Wire-level v2c GET on suppressed ifInOctets.10 -> noSuchInstance.
	resp := a.handlePacket(buildV2cGetRequest("public", 1, ifTableOID19458(10, 10)))
	errStatus, vbList := v2cResponseVBList(t, resp)
	if errStatus != errNoError {
		t.Fatalf("v2c GET ifInOctets.10 error-status = %d, want 0", errStatus)
	}
	vbs := decodeVarbindsFull(t, vbList)
	if len(vbs) != 1 || vbs[0].valTag != tagNoSuchInstance {
		t.Fatalf("v2c GET ifInOctets.10 = %+v, want noSuchInstance", vbs)
	}

	// Full wire-level v2c GETNEXT walk from interfaces root to endOfMibView.
	cur := []int{1, 3, 6, 1, 2, 1, 2}
	var walked [][]int
	for steps := 0; steps < 100; steps++ {
		resp := a.handlePacket(buildV2cGetNextRequest("public", 10+steps, [][]int{cur}))
		errStatus, vbList := v2cResponseVBList(t, resp)
		if errStatus != errNoError {
			t.Fatalf("GETNEXT step %d error-status = %d", steps, errStatus)
		}
		vbs := decodeVarbindsFull(t, vbList)
		if len(vbs) != 1 {
			t.Fatalf("GETNEXT step %d got %d varbinds, want 1", steps, len(vbs))
		}
		if vbs[0].valTag == tagEndOfMibView {
			break
		}
		if oidCompare(vbs[0].oid, cur) <= 0 {
			t.Fatalf("GETNEXT walk did not strictly advance: %v -> %v", cur, vbs[0].oid)
		}
		if vbs[0].valTag == tagCounter32 || vbs[0].valTag == tagCounter64 {
			t.Fatalf("GETNEXT walk leaked counter tag 0x%02x at %v when all rows unavailable", vbs[0].valTag, vbs[0].oid)
		}
		walked = append(walked, vbs[0].oid)
		cur = vbs[0].oid
		if steps == 99 {
			t.Fatal("GETNEXT walk did not terminate within 100 steps")
		}
	}
	// Expected transitions across empty counter blocks:
	// ifLastChange.11 -> ifName.10, and ifName.11 -> ifHighSpeed.10.
	assertAdjacent := func(prev, next []int) {
		t.Helper()
		for i := 0; i+1 < len(walked); i++ {
			if oidEqual(walked[i], prev) {
				if !oidEqual(walked[i+1], next) {
					t.Fatalf("walk after %v = %v, want %v", prev, walked[i+1], next)
				}
				return
			}
		}
		t.Fatalf("walk missing %v", prev)
	}
	assertAdjacent(ifTableOID19458(9, 11), ifXTableOID19458(1, 10))
	assertAdjacent(ifXTableOID19458(1, 11), ifXTableOID19458(15, 10))
	if len(walked) == 0 || !oidEqual(walked[len(walked)-1], ifXTableOID19458(18, 11)) {
		t.Fatalf("final walked OID = %v, want ifAlias.11", walked[len(walked)-1])
	}

	// Wire-level v2c GETBULK starting at ifInOctets (col 10) and ifHCInOctets (col 6)
	// advances directly to ifName.10 and ifHighSpeed.10.
	reqBulk := buildV2cGetBulkRequest("public", 200, 0, 2, [][]int{
		append(append([]int{}, oidIfTablePrefix...), 10),
		append(append([]int{}, oidIfXTablePrefix...), 6),
	})
	respBulk := a.handlePacket(reqBulk)
	errStatus, vbList = v2cResponseVBList(t, respBulk)
	if errStatus != errNoError {
		t.Fatalf("GETBULK error-status = %d, want 0", errStatus)
	}
	bulkVBs := decodeVarbindsFull(t, vbList)
	wantBulk := [][]int{
		ifXTableOID19458(1, 10),
		ifXTableOID19458(15, 10),
		ifXTableOID19458(1, 11),
		ifXTableOID19458(15, 11),
	}
	if len(bulkVBs) != len(wantBulk) {
		t.Fatalf("GETBULK returned %d varbinds, want %d", len(bulkVBs), len(wantBulk))
	}
	for i, want := range wantBulk {
		if !oidEqual(bulkVBs[i].oid, want) {
			t.Errorf("GETBULK vb[%d] OID = %v, want %v", i, bulkVBs[i].oid, want)
		}
	}
}
