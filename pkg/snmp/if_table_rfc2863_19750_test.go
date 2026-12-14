package snmp

import (
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestIfTableRFC2863ErrorDiscardColumns19750 verifies RFC 2863 §6 IF-MIB
// numeric column assignments for input/output discards and errors across both
// direct GET and GETNEXT table walks:
//   - 1.3.6.1.2.1.2.2.1.13 = ifInDiscards
//   - 1.3.6.1.2.1.2.2.1.14 = ifInErrors
//   - 1.3.6.1.2.1.2.2.1.19 = ifOutDiscards
//   - 1.3.6.1.2.1.2.2.1.20 = ifOutErrors
func TestIfTableRFC2863ErrorDiscardColumns19750(t *testing.T) {
	a := NewAgent(&config.SNMPConfig{})
	a.SetIfDataFn(func() []IfData {
		return []IfData{{
			IfIndex:         12,
			IfDescr:         "ge-0-0-1",
			IfType:          6,
			IfMtu:           1500,
			AdminStatus:     1,
			OperStatus:      1,
			InDiscards:      20,
			InErrors:        0,
			InUnknownProtos: 2,
			OutDiscards:     7,
			OutErrors:       13,
		}}
	})

	decodeUint32 := func(raw []byte) uint32 {
		var v uint32
		for _, b := range raw {
			v = (v << 8) | uint32(b)
		}
		return v
	}

	wantByOID := map[string]uint32{
		"1.3.6.1.2.1.2.2.1.13.12": 20, // ifInDiscards
		"1.3.6.1.2.1.2.2.1.14.12": 0,  // ifInErrors
		"1.3.6.1.2.1.2.2.1.15.12": 2,  // ifInUnknownProtos
		"1.3.6.1.2.1.2.2.1.19.12": 7,  // ifOutDiscards
		"1.3.6.1.2.1.2.2.1.20.12": 13, // ifOutErrors
	}

	explicitOIDs := []struct {
		name string
		oid  []int
		want uint32
	}{
		{"ifInDiscards", []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 13, 12}, 20},
		{"ifInErrors", []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 12}, 0},
		{"ifInUnknownProtos", []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 15, 12}, 2},
		{"ifOutDiscards", []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 19, 12}, 7},
		{"ifOutErrors", []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 12}, 13},
	}

	for _, tc := range explicitOIDs {
		val, tag := a.getOIDValue(tc.oid)
		if val == nil || tag != tagCounter32 {
			t.Fatalf("GET %s (%v): val=%v tag=0x%02x, want Counter32", tc.name, tc.oid, val, tag)
		}
		if got := decodeUint32(val); got != tc.want {
			t.Errorf("GET %s (%v) = %d, want %d", tc.name, tc.oid, got, tc.want)
		}
	}

	// Walk the entire ifTable via GETNEXT and verify the same RFC 2863 values.
	seen := make(map[string]uint32)
	cur := []int{1, 3, 6, 1, 2, 1, 2, 2, 1}
	for range 64 {
		nxt := a.findNextOID(cur)
		if nxt == nil || !oidHasPrefix(nxt, oidIfTablePrefix) {
			break
		}
		val, tag := a.getOIDValue(nxt)
		key := formatOIDInts(nxt)
		if _, wanted := wantByOID[key]; wanted {
			if tag != tagCounter32 {
				t.Errorf("WALK %s: tag=0x%02x, want Counter32", key, tag)
			}
			seen[key] = decodeUint32(val)
		}
		cur = nxt
	}

	for oidStr, want := range wantByOID {
		got, ok := seen[oidStr]
		if !ok {
			t.Errorf("WALK missed %s", oidStr)
			continue
		}
		if got != want {
			t.Errorf("WALK %s = %d, want %d", oidStr, got, want)
		}
	}
}

func formatOIDInts(oid []int) string {
	out := ""
	for i, n := range oid {
		if i > 0 {
			out += "."
		}
		out += fmt.Sprintf("%d", n)
	}
	return out
}
