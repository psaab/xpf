package trafficgen

import (
	"context"
	"encoding/binary"
	"testing"
)

type wireTupleKey struct {
	family byte
	proto  byte
	src    [16]byte
	dst    [16]byte
	sport  uint16
	dport  uint16
}

func extractWireTuple(t *testing.T, frame []byte) (wireTupleKey, byte) {
	t.Helper()
	l2 := l2Len(frame)
	et := binary.BigEndian.Uint16(frame[l2-2 : l2])
	var k wireTupleKey
	var tcpFlags byte
	switch et {
	case etherIPv4:
		ip := frame[l2:]
		k.family = 4
		k.proto = ip[9]
		copy(k.src[12:16], ip[12:16])
		copy(k.dst[12:16], ip[16:20])
		l4 := ip[ip4Len:]
		k.sport = binary.BigEndian.Uint16(l4[0:2])
		k.dport = binary.BigEndian.Uint16(l4[2:4])
		if k.proto == ProtoTCP {
			tcpFlags = l4[13]
		}
	case etherIPv6:
		ip := frame[l2:]
		k.family = 6
		k.proto = ip[6]
		copy(k.src[:], ip[8:24])
		copy(k.dst[:], ip[24:40])
		l4 := ip[ip6Len:]
		k.sport = binary.BigEndian.Uint16(l4[0:2])
		k.dport = binary.BigEndian.Uint16(l4[2:4])
	default:
		t.Fatalf("unexpected ethertype 0x%04x", et)
	}
	return k, tcpFlags
}

// perTupleBurstBackend models a multi-queue per-5-tuple-hashing DUT: frames
// belonging to the same wire 5-tuple are delivered strictly FIFO, while frames
// across distinct 5-tuples are delivered in interleaved bursts (simulating
// independent worker queues draining at different speeds).
type perTupleBurstBackend struct {
	t      *testing.T
	order  []wireTupleKey
	queues map[wireTupleKey][][]byte
}

func newPerTupleBurstBackend(t *testing.T) *perTupleBurstBackend {
	return &perTupleBurstBackend{
		t:      t,
		queues: make(map[wireTupleKey][][]byte),
	}
}

func (b *perTupleBurstBackend) SendBatch(frames [][]byte) (int, error) {
	for _, f := range frames {
		cp := make([]byte, len(f))
		copy(cp, f)
		k, _ := extractWireTuple(b.t, cp)
		if _, ok := b.queues[k]; !ok {
			b.order = append(b.order, k)
		}
		b.queues[k] = append(b.queues[k], cp)
	}
	return len(frames), nil
}

func (b *perTupleBurstBackend) Close() error { return nil }

// deliverInterleaved drains tuples in reverse registration order with burst
// skew so distinct 5-tuples are displaced by more than seqWindowBits (256)
// while every individual 5-tuple stays strictly FIFO.
func (b *perTupleBurstBackend) deliverInterleaved(sink *Sink, burst int) {
	// First flush the last tuple completely so it advances well ahead of earlier tuples.
	if len(b.order) > 1 {
		lastKey := b.order[len(b.order)-1]
		for _, frame := range b.queues[lastKey] {
			sink.HandleFrame(frame, 1)
		}
		b.queues[lastKey] = nil
	}
	for {
		progressed := false
		for i := len(b.order) - 1; i >= 0; i-- {
			k := b.order[i]
			q := b.queues[k]
			if len(q) == 0 {
				continue
			}
			n := burst
			if n > len(q) {
				n = len(q)
			}
			for _, frame := range q[:n] {
				sink.HandleFrame(frame, 1)
			}
			b.queues[k] = q[n:]
			progressed = true
		}
		if !progressed {
			return
		}
	}
}

func TestScatterKeepsSingle5TuplePerFlowSequenceSpace20391(t *testing.T) {
	t.Run("ipv4_udp_sport_and_dst_scatter_interleaved", func(t *testing.T) {
		be := newPerTupleBurstBackend(t)
		const (
			flows     = 12
			totalPkts = flows * 300 // 300 per flow > seqWindowBits (256)
		)
		gen := NewGenerator(GenConfig{
			Family:         4,
			Proto:          ProtoUDP,
			PacketSize:     64,
			Flows:          flows,
			SrcPortScatter: 4,
			DstScatter:     3,
			Batch:          64,
			MaxPackets:     totalPkts,
		}, be)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}

		flowTuple := make(map[uint16]wireTupleKey, flows)
		sports := make(map[uint16]struct{})
		dsts := make(map[[16]byte]struct{})
		for k, frames := range be.queues {
			sports[k.sport] = struct{}{}
			dsts[k.dst] = struct{}{}
			for _, f := range frames {
				p := ParsePacket(f)
				if !p.Valid {
					t.Fatalf("invalid generated frame")
				}
				if prev, ok := flowTuple[p.Flow]; ok && prev != k {
					t.Fatalf("flow %d split across multiple 5-tuples: %+v vs %+v", p.Flow, prev, k)
				}
				flowTuple[p.Flow] = k
			}
		}
		if len(sports) != 4 {
			t.Fatalf("distinct source ports = %d, want 4", len(sports))
		}
		if len(dsts) != 3 {
			t.Fatalf("distinct destination IPs = %d, want 3", len(dsts))
		}

		sink := NewSink(nil)
		be.deliverInterleaved(sink, 37)
		if sink.Valid() != totalPkts {
			t.Fatalf("valid=%d want %d", sink.Valid(), totalPkts)
		}
		if sink.Reorder() != 0 || sink.Loss() != 0 || sink.Dup() != 0 || sink.LossIndeterminate() {
			t.Fatalf("spurious impairment on per-tuple-FIFO delivery: loss=%d reorder=%d dup=%d indeterminate=%v",
				sink.Loss(), sink.Reorder(), sink.Dup(), sink.LossIndeterminate())
		}
		if sink.FlowsSeen() != flows {
			t.Fatalf("flowsSeen=%d want %d", sink.FlowsSeen(), flows)
		}
	})

	t.Run("ipv4_tcp_cadence_consistent_per_tuple", func(t *testing.T) {
		be := newPerTupleBurstBackend(t)
		const (
			flows     = 8
			totalPkts = flows * 16 // two full 8-packet SYN..FIN|ACK cycles per flow
		)
		gen := NewGenerator(GenConfig{
			Family:         4,
			Proto:          ProtoTCP,
			PacketSize:     76,
			Flows:          flows,
			SrcPortScatter: 4,
			DstScatter:     2,
			Batch:          32,
			MaxPackets:     totalPkts,
		}, be)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		if len(be.queues) != flows {
			t.Fatalf("wire tuple count = %d, want %d", len(be.queues), flows)
		}
		for k, frames := range be.queues {
			for i, f := range frames {
				_, flags := extractWireTuple(t, f)
				want := tcpCadence(uint32(i))
				if flags != want {
					t.Fatalf("tuple %+v pkt %d flags=0x%02x want 0x%02x", k, i, flags, want)
				}
			}
		}
		sink := NewSink(nil)
		be.deliverInterleaved(sink, 5)
		if sink.Valid() != totalPkts || sink.Reorder() != 0 || sink.Loss() != 0 {
			t.Fatalf("TCP interleaved delivery failed: valid=%d loss=%d reorder=%d",
				sink.Valid(), sink.Loss(), sink.Reorder())
		}
	})

	t.Run("single_flow_scatter_no_tuple_split", func(t *testing.T) {
		be := newPerTupleBurstBackend(t)
		const totalPkts = 600
		gen := NewGenerator(GenConfig{
			Family:         4,
			Proto:          ProtoUDP,
			PacketSize:     64,
			Flows:          1,
			SrcPortScatter: 4,
			DstScatter:     4,
			Batch:          64,
			MaxPackets:     totalPkts,
		}, be)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		if len(be.queues) != 1 {
			t.Fatalf("Flows=1 produced %d wire 5-tuples, want 1", len(be.queues))
		}
		sink := NewSink(nil)
		be.deliverInterleaved(sink, 16)
		if sink.Valid() != totalPkts || sink.Reorder() != 0 || sink.Loss() != 0 || sink.LossIndeterminate() {
			t.Fatalf("single-flow scatter failed: valid=%d loss=%d reorder=%d indet=%v",
				sink.Valid(), sink.Loss(), sink.Reorder(), sink.LossIndeterminate())
		}
	})

	t.Run("ipv6_udp_sport_scatter_interleaved", func(t *testing.T) {
		be := newPerTupleBurstBackend(t)
		const (
			flows     = 8
			totalPkts = flows * 100
		)
		gen := NewGenerator(GenConfig{
			Family:         6,
			Proto:          ProtoUDP,
			PacketSize:     128,
			Flows:          flows,
			SrcPortScatter: 4,
			Batch:          32,
			MaxPackets:     totalPkts,
			SrcIP6:         [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1},
			DstIP6:         [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2},
		}, be)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		sports := make(map[uint16]struct{})
		for k := range be.queues {
			sports[k.sport] = struct{}{}
		}
		if len(sports) != 4 {
			t.Fatalf("ipv6 distinct source ports = %d, want 4", len(sports))
		}
		sink := NewSink(nil)
		be.deliverInterleaved(sink, 19)
		if sink.Valid() != totalPkts || sink.Reorder() != 0 || sink.Loss() != 0 {
			t.Fatalf("ipv6 interleaved delivery failed: valid=%d loss=%d reorder=%d",
				sink.Valid(), sink.Loss(), sink.Reorder())
		}
	})
}
