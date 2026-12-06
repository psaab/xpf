package snmp

import (
	"bytes"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// decodeTimeTicks19513 decodes a BER TimeTicks content slice into uint32.
func decodeTimeTicks19513(t *testing.T, val []byte) uint32 {
	t.Helper()
	if len(val) == 0 || len(val) > 5 {
		t.Fatalf("invalid TimeTicks BER length %d (%x)", len(val), val)
	}
	var out uint32
	for _, b := range val {
		out = (out << 8) | uint32(b)
	}
	return out
}

func berReadTLV19513(data []byte) (tag byte, val, rest []byte, err error) {
	if len(data) < 2 {
		return 0, nil, nil, errTruncatedBER19513
	}
	tag = data[0]
	l, n, err := berDecodeLength(data[1:])
	if err != nil || len(data) < 1+n+l {
		return 0, nil, nil, errTruncatedBER19513
	}
	return tag, data[1+n : 1+n+l], data[1+n+l:], nil
}

var errTruncatedBER19513 = errSNMPTest("truncated BER TLV")

type errSNMPTest string

func (e errSNMPTest) Error() string { return string(e) }

// extractResponseTimeTicks19513 parses a v1/v2c or v3 GetResponse packet and
// returns the TimeTicks values of its varbinds in wire order.
func extractResponseTimeTicks19513(t *testing.T, resp []byte, isV3 bool) []uint32 {
	t.Helper()
	tag, msgBody, _, err := berReadTLV19513(resp)
	if err != nil || tag != tagSequence {
		t.Fatalf("outer SEQUENCE decode: tag=0x%x err=%v", tag, err)
	}
	_, _, rest, err := berReadTLV19513(msgBody) // version
	if err != nil {
		t.Fatalf("version decode: %v", err)
	}
	var pduBody []byte
	if isV3 {
		// msgGlobalData, msgSecurityParameters, msgData (scopedPDU)
		_, _, rest, err = berReadTLV19513(rest)
		if err != nil {
			t.Fatalf("v3 header decode: %v", err)
		}
		_, _, rest, err = berReadTLV19513(rest)
		if err != nil {
			t.Fatalf("v3 security params decode: %v", err)
		}
		sTag, scoped, _, err := berReadTLV19513(rest)
		if err != nil || sTag != tagSequence {
			t.Fatalf("v3 scopedPDU decode: tag=0x%x err=%v", sTag, err)
		}
		_, _, scoped, err = berReadTLV19513(scoped) // contextEngineID
		if err != nil {
			t.Fatalf("v3 contextEngineID decode: %v", err)
		}
		_, _, scoped, err = berReadTLV19513(scoped) // contextName
		if err != nil {
			t.Fatalf("v3 contextName decode: %v", err)
		}
		pTag, pb, _, err := berReadTLV19513(scoped)
		if err != nil || pTag != pduGetResponse {
			t.Fatalf("v3 GetResponse decode: tag=0x%x err=%v", pTag, err)
		}
		pduBody = pb
	} else {
		_, _, rest, err = berReadTLV19513(rest) // community
		if err != nil {
			t.Fatalf("community decode: %v", err)
		}
		pTag, pb, _, err := berReadTLV19513(rest)
		if err != nil || pTag != pduGetResponse {
			t.Fatalf("GetResponse decode: tag=0x%x err=%v", pTag, err)
		}
		pduBody = pb
	}
	// requestID, errorStatus, errorIndex, varbindList
	_, _, rest, err = berReadTLV19513(pduBody)
	if err != nil {
		t.Fatalf("requestID decode: %v", err)
	}
	_, errStatusBytes, rest, err := berReadTLV19513(rest)
	if err != nil {
		t.Fatalf("errorStatus decode: %v", err)
	}
	if len(errStatusBytes) != 1 || errStatusBytes[0] != 0 {
		t.Fatalf("unexpected GetResponse errorStatus = %x", errStatusBytes)
	}
	_, _, rest, err = berReadTLV19513(rest) // errorIndex
	if err != nil {
		t.Fatalf("errorIndex decode: %v", err)
	}
	vbTag, vbList, _, err := berReadTLV19513(rest)
	if err != nil || vbTag != tagSequence {
		t.Fatalf("varbindList decode: tag=0x%x err=%v", vbTag, err)
	}
	var ticks []uint32
	for len(vbList) > 0 {
		seqTag, vb, next, err := berReadTLV19513(vbList)
		if err != nil || seqTag != tagSequence {
			t.Fatalf("varbind decode: tag=0x%x err=%v", seqTag, err)
		}
		vbList = next
		_, _, valRest, err := berReadTLV19513(vb) // OID
		if err != nil {
			t.Fatalf("varbind OID decode: %v", err)
		}
		vTag, vBytes, _, err := berReadTLV19513(valRest)
		if err != nil || vTag != tagTimeTicks {
			t.Fatalf("varbind value tag=0x%x err=%v, want tagTimeTicks (0x%x)", vTag, err, tagTimeTicks)
		}
		ticks = append(ticks, decodeTimeTicks19513(t, vBytes))
	}
	return ticks
}

// TestAgentStartTimeAndSysUpTime19513 verifies Agent.StartTime() and
// Agent.SysUpTime() (#19513): StartTime exposes the monotonic agent start
// timestamp, SysUpTime agrees with the wire-encoded sysUpTime.0 TimeTicks,
// non-positive elapsed times clamp to 0 (no uint32 underflow), and durations
// past 2^32 hundredths wrap modulo 2^32 per RFC 2578.
func TestAgentStartTimeAndSysUpTime19513(t *testing.T) {
	dir := t.TempDir()
	before := time.Now()
	a := NewAgentWithPaths(&config.SNMPConfig{},
		filepath.Join(dir, "engineboots"),
		filepath.Join(dir, "engine-id"),
	)
	after := time.Now()

	st := a.StartTime()
	if st.Before(before) || st.After(after) {
		t.Fatalf("StartTime() = %v, want between %v and %v", st, before, after)
	}

	// Wire sysUpTime.0 must match SysUpTime() within a small scheduling window.
	lo := a.SysUpTime()
	val, tag := a.getOIDValue(oidSysUpTime)
	hi := a.SysUpTime()
	if tag != tagTimeTicks {
		t.Fatalf("sysUpTime.0 tag = 0x%x, want tagTimeTicks (0x%x)", tag, tagTimeTicks)
	}
	matched := false
	for ticks := lo; ticks <= hi; ticks++ {
		if bytes.Equal(val, berEncodeTimeTicks(int(ticks))) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("wire sysUpTime.0 = %x, want TimeTicks in [%d, %d]", val, lo, hi)
	}

	// Future startTime (negative duration) must clamp to 0, never underflow.
	future := &Agent{startTime: time.Now().Add(time.Hour)}
	if got := future.SysUpTime(); got != 0 {
		t.Fatalf("SysUpTime() with future startTime = %d, want 0", got)
	}

	// Elapsed time past 2^32 TimeTicks (~497.1 days) wraps modulo 2^32.
	wrapDuration := time.Duration(uint64(1)<<32)*10*time.Millisecond + 250*time.Millisecond
	wrapped := &Agent{startTime: time.Now().Add(-wrapDuration)}
	gotWrap := wrapped.SysUpTime()
	if gotWrap < 25 || gotWrap > 100 {
		t.Fatalf("SysUpTime() after 2^32+25 ticks = %d, want ~25 (modulo 2^32 wrap)", gotWrap)
	}
}

// TestSinglePDUGetSysUpTimeAndIfLastChangeNoInversion19513 proves that a
// single GET(sysUpTime.0, ifLastChange.<idx>) PDU across SNMPv1, v2c, and v3
// pre-warms the interface snapshot BEFORE sampling sysUpTime.0 (#19513), so a
// transition stamped during a slow ifDataFn never yields ifLastChange >
// sysUpTime in the same response, while a pure GET(sysUpTime.0) still invokes
// ifDataFn zero times.
func TestSinglePDUGetSysUpTimeAndIfLastChangeNoInversion19513(t *testing.T) {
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
	var ifDataCalls atomic.Int32
	a.SetIfDataFn(func() []IfData {
		ifDataCalls.Add(1)
		// Simulate slow LinkList + ethtool dump during which a transition is
		// stamped near the end of the snapshot. Without prewarmForGET,
		// sysUpTime.0 would be sampled BEFORE this 35ms sleep, inverting
		// ifLastChange > sysUpTime by ~3 ticks in the same PDU!
		time.Sleep(35 * time.Millisecond)
		return []IfData{{
			IfIndex:    42,
			IfDescr:    "ge-0-0-1",
			OperStatus: 2,
			LastChange: a.SysUpTime(),
		}}
	})

	// Pure system-group GET(sysUpTime.0) must NOT trigger ifDataFn.
	pureResp := a.handlePacket(buildV2cGetRequest("public", 1, oidSysUpTime))
	if pureResp == nil {
		t.Fatal("v2c pure GET(sysUpTime.0) returned nil")
	}
	if got := ifDataCalls.Load(); got != 0 {
		t.Fatalf("pure GET(sysUpTime.0) called ifDataFn %d times, want 0", got)
	}

	ifLastChange42 := []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 9, 42}
	oids := [][]int{oidSysUpTime, ifLastChange42}

	// SNMPv1 GET(sysUpTime.0, ifLastChange.42)
	v1Resp := a.handlePacket(buildV1Request(pduGetRequest, "public", 2, oids))
	if v1Resp == nil {
		t.Fatal("v1 GET(sysUpTime.0, ifLastChange.42) returned nil")
	}
	v1Ticks := extractResponseTimeTicks19513(t, v1Resp, false)
	if len(v1Ticks) != 2 || v1Ticks[1] == 0 || v1Ticks[1] > v1Ticks[0] {
		t.Fatalf("v1 single-PDU inversion: sysUpTime=%v ifLastChange=%v (ticks=%v)", v1Ticks[0], v1Ticks[1], v1Ticks)
	}

	// SNMPv2c GET(sysUpTime.0, ifLastChange.42)
	v2Resp := a.handlePacket(buildV2cGetRequestMulti("public", 3, oids))
	if v2Resp == nil {
		t.Fatal("v2c GET(sysUpTime.0, ifLastChange.42) returned nil")
	}
	v2Ticks := extractResponseTimeTicks19513(t, v2Resp, false)
	if len(v2Ticks) != 2 || v2Ticks[1] == 0 || v2Ticks[1] > v2Ticks[0] {
		t.Fatalf("v2c single-PDU inversion: sysUpTime=%v ifLastChange=%v (ticks=%v)", v2Ticks[0], v2Ticks[1], v2Ticks)
	}

	// SNMPv3 GET(sysUpTime.0, ifLastChange.42)
	u := a.snapshotV3User("monitor")
	if u == nil {
		t.Fatal("v3 user monitor not initialized")
	}
	v3Req := buildV3RequestCtx(t, "sha256", "monitor", a.engineID, u.authKey,
		a.engineBoots, a.engineTime(), 1472, nil, pduGetRequest, 0, 0, oids)
	v3Resp := a.handlePacket(v3Req)
	if v3Resp == nil {
		t.Fatal("v3 GET(sysUpTime.0, ifLastChange.42) returned nil")
	}
	v3Ticks := extractResponseTimeTicks19513(t, v3Resp, true)
	if len(v3Ticks) != 2 || v3Ticks[1] == 0 || v3Ticks[1] > v3Ticks[0] {
		t.Fatalf("v3 single-PDU inversion: sysUpTime=%v ifLastChange=%v (ticks=%v)", v3Ticks[0], v3Ticks[1], v3Ticks)
	}
}
