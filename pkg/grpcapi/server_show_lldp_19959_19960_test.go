package grpcapi

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/lldp"
)

func buildWireLLDPNeighbor19960(t *testing.T, chassisTLV, portTLV []byte, ttl uint16, iface, sysName string, seen time.Time) *lldp.Neighbor {
	t.Helper()
	var payload []byte
	add := func(typ int, val []byte) {
		enc, err := lldp.EncodeTLV(typ, val)
		if err != nil {
			t.Fatalf("EncodeTLV(%d): %v", typ, err)
		}
		payload = append(payload, enc...)
	}
	add(1, chassisTLV)
	add(2, portTLV)
	ttlBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(ttlBytes, ttl)
	add(3, ttlBytes)
	if sysName != "" {
		add(5, []byte(sysName))
	}
	add(0, nil)

	n := lldp.ParseTLVs(payload)
	if n == nil {
		t.Fatalf("ParseTLVs returned nil")
	}
	n.Interface = iface
	n.LastSeen = seen
	n.ExpiresAt = seen.Add(time.Duration(ttl) * time.Second)
	return n
}

func TestShowTextLLDPNeighborsStoppedVsEmptyAndCollisions19959_19960(t *testing.T) {
	// #19959: stopped vs running-empty states on the gRPC renderer.
	t.Run("stopped-and-running-empty", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fn   func() lldp.NeighborSnapshot
			want string
		}{
			{
				name: "nil-callback",
				fn:   nil,
				want: "LLDP not running\n",
			},
			{
				name: "stopped-snapshot",
				fn:   func() lldp.NeighborSnapshot { return lldp.NeighborSnapshot{Running: false} },
				want: "LLDP not running\n",
			},
			{
				name: "running-empty-snapshot",
				fn:   func() lldp.NeighborSnapshot { return lldp.NeighborSnapshot{Running: true} },
				want: "No LLDP neighbors discovered\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := NewServer("", Config{
					Store:           newConfigStore(t, t.TempDir()+"/xpf.conf"),
					LLDPNeighborsFn: tc.fn,
				})
				resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "lldp-neighbors"})
				if err != nil {
					t.Fatalf("ShowText(lldp-neighbors) error = %v", err)
				}
				if got := resp.GetOutput(); got != tc.want {
					t.Fatalf("output = %q, want %q", got, tc.want)
				}
			})
		}
	})

	// #19960: cross-subtype port collision + withdrawal stability on gRPC.
	t.Run("cross-subtype-port-collision", func(t *testing.T) {
		seen := time.Now().Add(-5 * time.Second)
		chassis := []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
		nAlias := buildWireLLDPNeighbor19960(t, chassis, append([]byte{1}, "eth0"...), 120, "eth0", "sw1", seen)
		nIfName := buildWireLLDPNeighbor19960(t, chassis, append([]byte{5}, "eth0"...), 120, "eth0", "sw1", seen)
		nLocal := buildWireLLDPNeighbor19960(t, chassis, append([]byte{7}, "eth0"...), 120, "eth0", "sw1", seen)

		cur := []*lldp.Neighbor{nAlias, nIfName, nLocal}
		s := NewServer("", Config{
			Store: newConfigStore(t, t.TempDir()+"/xpf.conf"),
			LLDPNeighborsFn: func() lldp.NeighborSnapshot {
				return lldp.NeighborSnapshot{Running: true, Neighbors: cur}
			},
		})
		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "lldp-neighbors"})
		if err != nil {
			t.Fatalf("ShowText error = %v", err)
		}
		outBefore := resp.GetOutput()
		lines := strings.Split(strings.TrimSuffix(outBefore, "\n"), "\n")
		if len(lines) != 4 {
			t.Fatalf("want 4 lines, got %d:\n%s", len(lines), outBefore)
		}
		if lines[1] == lines[2] || lines[2] == lines[3] || lines[1] == lines[3] {
			t.Fatalf("cross-subtype rows collapsed:\n%s", outBefore)
		}
		if !strings.Contains(outBefore, `"eth0" [ifalias]`) ||
			!strings.Contains(outBefore, `"eth0" [ifname]`) ||
			!strings.Contains(outBefore, `"eth0" [local]`) {
			t.Fatalf("missing subtype qualifiers:\n%s", outBefore)
		}

		cur = []*lldp.Neighbor{nIfName, nLocal}
		respAfter, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "lldp-neighbors"})
		if err != nil {
			t.Fatalf("ShowText after withdraw error = %v", err)
		}
		outAfter := respAfter.GetOutput()
		if !strings.Contains(outAfter, `"eth0" [ifname]`) || !strings.Contains(outAfter, `"eth0" [local]`) {
			t.Fatalf("post-withdrawal qualifiers changed:\n%s", outAfter)
		}
	})

	// #19960: same-subtype raw-bytes chassis collision + withdrawal stability on gRPC.
	t.Run("same-subtype-raw-bytes-collision", func(t *testing.T) {
		seen := time.Now().Add(-5 * time.Second)
		port := append([]byte{5}, "eth0"...)
		nA := buildWireLLDPNeighbor19960(t, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x01}, port, 120, "eth0", "sw1", seen)
		nB := buildWireLLDPNeighbor19960(t, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02}, port, 120, "eth0", "sw1", seen)
		nC := buildWireLLDPNeighbor19960(t, []byte{4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x03}, port, 120, "eth0", "sw1", seen)

		cur := []*lldp.Neighbor{nA, nB, nC}
		s := NewServer("", Config{
			Store: newConfigStore(t, t.TempDir()+"/xpf.conf"),
			LLDPNeighborsFn: func() lldp.NeighborSnapshot {
				return lldp.NeighborSnapshot{Running: true, Neighbors: cur}
			},
		})
		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "lldp-neighbors"})
		if err != nil {
			t.Fatalf("ShowText error = %v", err)
		}
		outBefore := resp.GetOutput()
		beforeLines := strings.Split(strings.TrimSuffix(outBefore, "\n"), "\n")
		if len(beforeLines) != 4 {
			t.Fatalf("want 4 lines, got %d:\n%s", len(beforeLines), outBefore)
		}
		if beforeLines[1] == beforeLines[2] || beforeLines[2] == beforeLines[3] || beforeLines[1] == beforeLines[3] {
			t.Fatalf("raw-bytes rows collapsed:\n%s", outBefore)
		}
		if !strings.Contains(beforeLines[1], `[mac#`) || !strings.Contains(beforeLines[2], `[mac#`) {
			t.Fatalf("missing raw-identity hash qualifiers:\n%s", outBefore)
		}
		fieldsB := strings.Fields(beforeLines[2])
		fieldsC := strings.Fields(beforeLines[3])
		cur = []*lldp.Neighbor{nB, nC}
		respAfter, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "lldp-neighbors"})
		if err != nil {
			t.Fatalf("ShowText after withdraw error = %v", err)
		}
		outAfter := respAfter.GetOutput()
		afterLines := strings.Split(strings.TrimSuffix(outAfter, "\n"), "\n")
		if len(afterLines) != 3 {
			t.Fatalf("after withdraw want 3 lines, got %d:\n%s", len(afterLines), outAfter)
		}
		if !strings.Contains(afterLines[1], fieldsB[2]) || !strings.Contains(afterLines[2], fieldsC[2]) {
			t.Fatalf("raw-identity discriminators shifted after withdrawal:\nbefore:\n%s\nafter:\n%s", outBefore, outAfter)
		}
	})
}
