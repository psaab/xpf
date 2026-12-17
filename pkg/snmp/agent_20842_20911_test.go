package snmp

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestSNMPMultiVarbindSystemMetadataCoherentAcrossUpdateConfig20842 verifies #20842:
// a multi-varbind GET (v2c and v3) reading sysContact and sysLocation pins one
// immutable SNMPConfig pointer per PDU so a concurrent UpdateConfig landing
// between varbind reads returns either the complete old pair or the complete
// new pair (never a mixed pair), and the next PDU observes the new pair.
func TestSNMPMultiVarbindSystemMetadataCoherentAcrossUpdateConfig20842(t *testing.T) {
	oldCfg := &config.SNMPConfig{
		Contact:     "old-contact@example.net",
		Location:    "old-rack-1",
		Description: "old-desc",
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
	}
	newCfg := &config.SNMPConfig{
		Contact:     "new-contact@example.net",
		Location:    "new-rack-2",
		Description: "new-desc",
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
	}

	a := NewAgent(oldCfg)
	swapped := false
	a.onOIDReadHook = func(oid []int) {
		if !swapped && oidEqual(oid, oidSysContact) {
			swapped = true
			a.UpdateConfig(newCfg)
		}
	}

	// PDU 1 (v2c GET of sysContact + sysLocation): must observe coherent OLD pair.
	pdu := buildTestGetPDU(1, [][]int{oidSysContact, oidSysLocation})
	resp := a.handleGet([]byte("public"), pdu)
	if resp == nil {
		t.Fatal("handleGet returned nil response")
	}
	if !swapped {
		t.Fatal("expected mid-PDU UpdateConfig hook to trigger")
	}
	vbs := decodeTestResponseVarbinds(t, resp)
	if len(vbs) != 2 {
		t.Fatalf("PDU 1 varbinds = %d, want 2", len(vbs))
	}
	gotContact, gotLocation := string(vbs[0].value), string(vbs[1].value)
	if gotContact != oldCfg.Contact || gotLocation != oldCfg.Location {
		t.Fatalf("PDU 1 returned mixed/stale metadata (%q, %q), want coherent old pair (%q, %q)",
			gotContact, gotLocation, oldCfg.Contact, oldCfg.Location)
	}

	// PDU 2: must observe coherent NEW pair.
	resp2 := a.handleGet([]byte("public"), pdu)
	vbs2 := decodeTestResponseVarbinds(t, resp2)
	if len(vbs2) != 2 {
		t.Fatalf("PDU 2 varbinds = %d, want 2", len(vbs2))
	}
	if string(vbs2[0].value) != newCfg.Contact || string(vbs2[1].value) != newCfg.Location {
		t.Fatalf("PDU 2 returned (%q, %q), want coherent new pair (%q, %q)",
			string(vbs2[0].value), string(vbs2[1].value), newCfg.Contact, newCfg.Location)
	}

	// Same per-PDU snapshot coherence via v3 dispatch seam (shared ifSnapshot).
	a.UpdateConfig(oldCfg)
	swapped = false
	snap := a.newIfSnapshot()
	cVal, _ := a.getOIDValueSnap(oidSysContact, snap)
	lVal, _ := a.getOIDValueSnap(oidSysLocation, snap)
	if string(cVal) != oldCfg.Contact || string(lVal) != oldCfg.Location {
		t.Fatalf("shared snapshot returned (%q, %q), want (%q, %q)",
			string(cVal), string(lVal), oldCfg.Contact, oldCfg.Location)
	}
	snap2 := a.newIfSnapshot()
	cVal2, _ := a.getOIDValueSnap(oidSysContact, snap2)
	lVal2, _ := a.getOIDValueSnap(oidSysLocation, snap2)
	if string(cVal2) != newCfg.Contact || string(lVal2) != newCfg.Location {
		t.Fatalf("next snapshot returned (%q, %q), want (%q, %q)",
			string(cVal2), string(lVal2), newCfg.Contact, newCfg.Location)
	}
}

func buildTestGetPDU(reqID int, oids [][]int) []byte {
	var vbBytes []byte
	for _, oid := range oids {
		vb := append(berEncodeTLV(tagObjectIdentifier, berEncodeOID(oid)), berEncodeTLV(tagNull, nil)...)
		vbBytes = append(vbBytes, berEncodeTLV(tagSequence, vb)...)
	}
	var body []byte
	body = append(body, berEncodeTLV(tagInteger, berEncodeIntegerValue(reqID))...)
	body = append(body, berEncodeTLV(tagInteger, berEncodeIntegerValue(0))...)
	body = append(body, berEncodeTLV(tagInteger, berEncodeIntegerValue(0))...)
	body = append(body, berEncodeTLV(tagSequence, vbBytes)...)
	return body
}

func decodeTestResponseVarbinds(t *testing.T, pkt []byte) []varbind {
	t.Helper()
	msgBody, _, err := berDecodeTLV(pkt)
	if err != nil {
		t.Fatalf("decode outer message: %v", err)
	}
	// Skip version, community
	_, rest, err := berDecodeTLV(msgBody)
	if err != nil {
		t.Fatalf("decode version: %v", err)
	}
	_, rest, err = berDecodeTLV(rest)
	if err != nil {
		t.Fatalf("decode community: %v", err)
	}
	pduBody, _, err := berDecodeTLV(rest)
	if err != nil {
		t.Fatalf("decode PDU: %v", err)
	}
	// Skip requestID, errStatus, errIndex
	for i := 0; i < 3; i++ {
		_, pduBody, err = berDecodeTLV(pduBody)
		if err != nil {
			t.Fatalf("decode PDU header field %d: %v", i, err)
		}
	}
	vbList, _, err := berDecodeTLV(pduBody)
	if err != nil {
		t.Fatalf("decode varbind list: %v", err)
	}
	var out []varbind
	for len(vbList) > 0 {
		vbBody, next, err := berDecodeTLV(vbList)
		if err != nil {
			t.Fatalf("decode varbind: %v", err)
		}
		vbList = next
		oidBytes, valRest, err := berDecodeTLV(vbBody)
		if err != nil {
			t.Fatalf("decode varbind oid: %v", err)
		}
		oid, err := berDecodeOID(oidBytes)
		if err != nil {
			t.Fatalf("berDecodeOID: %v", err)
		}
		valTag := valRest[0]
		valBytes, _, err := berDecodeTLV(valRest)
		if err != nil {
			t.Fatalf("decode varbind val: %v", err)
		}
		out = append(out, varbind{oid: oid, tag: valTag, value: valBytes})
	}
	return out
}

// TestFindNextOIDSnapMatchesOracleAndAvoidsFullGridAlloc20911 verifies #20911:
//  1. A complete GETNEXT walk using findNextOIDSnap matches the independent
//     mibOIDs() lexicographic oracle across unsorted rows and rows with
//     CountersUnavailable=true.
//  2. A single deep GETNEXT successor at 1 and 256 interfaces never builds
//     snap.mibOIDs() (snap.oidsBuilt remains false) and does O(1) OID allocations
//     rather than O(30*I) full-grid construction.
func TestFindNextOIDSnapMatchesOracleAndAvoidsFullGridAlloc20911(t *testing.T) {
	// Unsorted rows with mixed CountersUnavailable states.
	ifaces := []IfData{
		{IfIndex: 12, IfDescr: "ge-0/0/2", IfType: 6, CountersUnavailable: true},
		{IfIndex: 3, IfDescr: "lo", IfType: 24, CountersUnavailable: false},
		{IfIndex: 7, IfDescr: "ge-0/0/1", IfType: 6, CountersUnavailable: false},
		{IfIndex: 1, IfDescr: "ge-0/0/0", IfType: 6, CountersUnavailable: true},
	}
	a := NewAgent(&config.SNMPConfig{})
	a.SetIfDataFn(func() []IfData { return ifaces })

	oracle := a.newIfSnapshot().mibOIDs()
	// Walk from {1,3} via findNextOIDSnap and compare element-by-element.
	walkSnap := a.newIfSnapshot()
	var walked [][]int
	cur := []int{1, 3}
	for {
		nxt := a.findNextOIDSnap(cur, walkSnap)
		if nxt == nil {
			break
		}
		walked = append(walked, nxt)
		cur = nxt
		if len(walked) > len(oracle)+10 {
			t.Fatalf("walk did not terminate after %d steps (oracle=%d)", len(walked), len(oracle))
		}
	}
	if walkSnap.oidsBuilt {
		t.Fatal("findNextOIDSnap unexpectedly materialized full mibOIDs() grid")
	}
	if len(walked) != len(oracle) {
		t.Fatalf("walked %d OIDs, oracle has %d", len(walked), len(oracle))
	}
	for i := range oracle {
		if !oidEqual(walked[i], oracle[i]) {
			t.Fatalf("walk mismatch at %d: got %v, want %v", i, walked[i], oracle[i])
		}
	}

	// Verify edge probes: table prefixes, partial column OIDs, extra trailing sub-IDs.
	for _, probe := range [][]int{
		{1, 3, 6, 1, 2, 1, 2, 2, 1},
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 6},
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 10},
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 3, 99},
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 99},
		{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, 7, 0},
	} {
		// Find expected via linear scan of oracle.
		var want []int
		for _, cand := range oracle {
			if oidCompare(cand, probe) > 0 {
				want = cand
				break
			}
		}
		got := a.findNextOIDSnap(probe, a.newIfSnapshot())
		if !oidEqual(got, want) {
			t.Fatalf("probe %v: got %v, want %v", probe, got, want)
		}
	}

	// Deep single successor at 1 vs 256 interfaces must never materialize mibOIDs()
	// and must keep per-lookup allocations O(1) independent of interface count.
	measureDeepAllocs := func(n int) float64 {
		rows := make([]IfData, n)
		for i := 0; i < n; i++ {
			rows[i] = IfData{IfIndex: i + 1, IfDescr: "eth", IfType: 6}
		}
		ag := NewAgent(&config.SNMPConfig{})
		ag.SetIfDataFn(func() []IfData { return rows })
		probe := append(append([]int(nil), oidIfXTablePrefix...), 18, n/2)
		snap := ag.newIfSnapshot()
		if got := ag.findNextOIDSnap(probe, snap); got == nil {
			t.Fatalf("n=%d deep successor returned nil", n)
		}
		if snap.oidsBuilt {
			t.Fatalf("n=%d deep successor built mibOIDs()", n)
		}
		return testing.AllocsPerRun(20, func() {
			s := ag.newIfSnapshot()
			_ = ag.findNextOIDSnap(probe, s)
		})
	}
	allocs1 := measureDeepAllocs(1)
	allocs256 := measureDeepAllocs(256)
	// Full grid at 256 rows would allocate > 7,680 OID slices per call.
	// Indexed lookup does O(1) slice allocations (~5-15 total).
	if allocs256 > 64 {
		t.Fatalf("deep successor at 256 interfaces allocated %.1f allocs/run (1 iface=%.1f), expected O(1) without full-grid build",
			allocs256, allocs1)
	}
}
