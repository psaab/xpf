package snmp

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func unsortedIfData19962(n int) []IfData {
	// Deterministic non-monotonic order (interleaving high and low indices).
	out := make([]IfData, 0, n)
	for i := 0; i < n; i++ {
		var idx int
		if i%2 == 0 {
			idx = n - i/2
		} else {
			idx = i/2 + 1
		}
		out = append(out, IfData{
			IfIndex:          idx,
			IfDescr:          fmt.Sprintf("ge-0-0-%d", idx),
			IfName:           fmt.Sprintf("ge-0/0/%d", idx),
			IfAlias:          fmt.Sprintf("uplink-%d", idx),
			IfType:           6,
			IfMtu:            1500,
			IfSpeed:          1_000_000_000,
			IfHighSpeed:      1000,
			AdminStatus:      1,
			OperStatus:       1,
			LastChange:       uint32(idx * 10),
			InOctets:         uint32(idx * 100),
			OutOctets:        uint32(idx * 200),
			HCInOctets:       uint64(idx) * 10_000,
			HCOutOctets:      uint64(idx) * 20_000,
			InUcastPkts:      uint32(idx * 3),
			OutUcastPkts:     uint32(idx * 4),
			HCInUcastPkts:    uint64(idx) * 30,
			HCOutUcastPkts:   uint64(idx) * 40,
			InMulticastPkts:  uint32(idx),
			OutBroadcastPkts: uint32(idx * 2),
		})
	}
	return out
}

// #19962: Lazy ifIndex->row indexing in ifSnapshot must match linear
// getIfTableValue/getIfXTableValue byte-for-byte on unsorted providers,
// unavailable counters, duplicate ifIndex (first-match), and missing instances,
// while preserving zero provider calls for system-only requests.
func TestIfSnapshotIndexedLookupMatchesLinearAndLazy19962(t *testing.T) {
	ifaces := []IfData{
		{IfIndex: 25, IfDescr: "ge-0-0-25", IfName: "ge-0/0/25", IfType: 6, IfMtu: 9000, InOctets: 250, HCInOctets: 25000},
		{IfIndex: 3, IfDescr: "ge-0-0-3", IfName: "ge-0/0/3", IfType: 6, IfMtu: 1500, CountersUnavailable: true, InOctets: 999, HCInOctets: 99999},
		{IfIndex: 19, IfDescr: "ge-0-0-19-first", IfName: "ge-0/0/19", IfType: 6, IfMtu: 1500, InOctets: 190, HCInOctets: 19000},
		{IfIndex: 19, IfDescr: "ge-0-0-19-dup", IfName: "dup", IfType: 6, IfMtu: 1200, InOctets: 999},
		{IfIndex: 1, IfDescr: "lo", IfName: "lo", IfType: 24, IfMtu: 65536, OutOctets: 10, HCOutOctets: 1000},
		{IfIndex: 42, IfDescr: "ge-0-0-42", IfName: "ge-0/0/42", IfAlias: "wan", IfType: 6, IfHighSpeed: 10000, OutOctets: 420, HCOutOctets: 42000},
	}

	var calls int
	a := NewAgent(&config.SNMPConfig{
		Communities: map[string]*config.SNMPCommunity{
			"public": {Name: "public", Authorization: "read-only"},
		},
	})
	a.SetIfDataFn(func() []IfData {
		calls++
		return ifaces
	})

	// 1. System-only GET/GETNEXT must trigger ZERO provider calls and build no index.
	sysSnap := a.newIfSnapshot()
	for _, oid := range [][]int{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation} {
		val, tag := a.getOIDValueSnap(oid, sysSnap)
		if val == nil || tag == 0 {
			t.Fatalf("system OID %v returned empty (%v, %d)", oid, val, tag)
		}
	}
	if nxt := a.findNextOIDSnap([]int{1, 3, 6, 1, 2, 1, 1}, sysSnap); !oidEqual(nxt, oidSysDescr) {
		t.Fatalf("system GETNEXT got %v, want sysDescr", nxt)
	}
	if calls != 0 || sysSnap.loaded || sysSnap.byIndexBuilt {
		t.Fatalf("system-only requests touched provider/index: calls=%d loaded=%v byIndexBuilt=%v",
			calls, sysSnap.loaded, sysSnap.byIndexBuilt)
	}

	// 2. ifNumber.0 loads snapshot once but does NOT allocate the row index.
	numSnap := a.newIfSnapshot()
	if val, tag := a.getOIDValueSnap(oidIfNumber, numSnap); tag != tagInteger || len(val) == 0 {
		t.Fatalf("ifNumber got (%v, %d)", val, tag)
	}
	if calls != 1 || !numSnap.loaded || numSnap.byIndexBuilt {
		t.Fatalf("ifNumber state: calls=%d loaded=%v byIndexBuilt=%v, want 1/true/false",
			calls, numSnap.loaded, numSnap.byIndexBuilt)
	}

	// 3. Complete value equivalence on every ifTable and ifXTable column,
	// including unavailable counters, duplicate ifIndex first-match, and
	// missing instances/columns. Test ifTable-only and ifXTable-only snapshots
	// independently so reverting either table's indexed lookup fails.
	probeIndices := []int{1, 3, 19, 25, 42, 0, 2, 999}

	calls = 0
	ifTableSnap := a.newIfSnapshot()
	for _, col := range append(append([]int(nil), ifTableColumns...), 6, 99) {
		for _, ifIdx := range probeIndices {
			oid := append(append([]int(nil), oidIfTablePrefix...), col, ifIdx)
			gotVal, gotTag := a.getOIDValueSnap(oid, ifTableSnap)
			wantVal, wantTag := getIfTableValue(col, ifIdx, ifaces)
			if wantVal == nil {
				wantTag = oidAbsenceTag(oid)
			}
			if gotTag != wantTag || !bytes.Equal(gotVal, wantVal) {
				t.Fatalf("ifTable col=%d ifIdx=%d: got (%x, 0x%02x), want (%x, 0x%02x)",
					col, ifIdx, gotVal, gotTag, wantVal, wantTag)
			}
		}
	}
	if calls != 1 || !ifTableSnap.byIndexBuilt {
		t.Fatalf("ifTable-only snapshot should trigger 1 provider call and build row index: calls=%d byIndexBuilt=%v",
			calls, ifTableSnap.byIndexBuilt)
	}

	calls = 0
	ifXTableSnap := a.newIfSnapshot()
	for _, col := range append(append([]int(nil), ifXTableColumns...), 8, 99) {
		for _, ifIdx := range probeIndices {
			oid := append(append([]int(nil), oidIfXTablePrefix...), col, ifIdx)
			gotVal, gotTag := a.getOIDValueSnap(oid, ifXTableSnap)
			wantVal, wantTag := getIfXTableValue(col, ifIdx, ifaces)
			if wantVal == nil {
				wantTag = oidAbsenceTag(oid)
			}
			if gotTag != wantTag || !bytes.Equal(gotVal, wantVal) {
				t.Fatalf("ifXTable col=%d ifIdx=%d: got (%x, 0x%02x), want (%x, 0x%02x)",
					col, ifIdx, gotVal, gotTag, wantVal, wantTag)
			}
		}
	}
	if calls != 1 || !ifXTableSnap.byIndexBuilt {
		t.Fatalf("ifXTable-only snapshot should trigger 1 provider call and build row index: calls=%d byIndexBuilt=%v",
			calls, ifXTableSnap.byIndexBuilt)
	}

	// 4. Complete successor-plus-value walk over unsorted interfaces.
	calls = 0
	walkSnap := a.newIfSnapshot()
	cur := []int{}
	seenIfTable := 0
	seenIfXTable := 0
	for range 10000 {
		nxt := a.findNextOIDSnap(cur, walkSnap)
		if nxt == nil {
			break
		}
		val, tag := a.getOIDValueSnap(nxt, walkSnap)
		if val == nil || tag == tagNoSuchObject || tag == tagNoSuchInstance {
			t.Fatalf("walked OID %v resolved to absent value/tag (%v, 0x%02x)", nxt, val, tag)
		}
		if oidHasPrefix(nxt, oidIfTablePrefix) {
			seenIfTable++
		} else if oidHasPrefix(nxt, oidIfXTablePrefix) {
			seenIfXTable++
		}
		cur = nxt
	}
	if calls != 1 {
		t.Fatalf("full walk called ifDataFn %d times, want 1", calls)
	}
	if seenIfTable == 0 || seenIfXTable == 0 {
		t.Fatalf("walk visited ifTable=%d ifXTable=%d, want both > 0", seenIfTable, seenIfXTable)
	}
}

// BenchmarkFullWalkWithValuesByInterfaceCount19962 measures complete
// successor-plus-value walks (findNextOIDSnap + getOIDValueSnap) over unsorted
// inventories of 1, 8, 64, and 256 interfaces (#19962).
func BenchmarkFullWalkWithValuesByInterfaceCount19962(b *testing.B) {
	for _, n := range []int{1, 8, 64, 256} {
		b.Run(fmt.Sprintf("ifaces=%d", n), func(b *testing.B) {
			ifaces := unsortedIfData19962(n)
			a := agentWithIfaces(ifaces)
			b.ResetTimer()
			for range b.N {
				snap := a.newIfSnapshot()
				cur := oidIfTablePrefix
				count := 0
				for {
					nxt := a.findNextOIDSnap(cur, snap)
					if nxt == nil {
						break
					}
					val, _ := a.getOIDValueSnap(nxt, snap)
					if val == nil {
						b.Fatalf("missing value for walked OID %v", nxt)
					}
					cur = nxt
					count++
				}
				if count == 0 {
					b.Fatal("empty walk")
				}
			}
		})
	}
}
