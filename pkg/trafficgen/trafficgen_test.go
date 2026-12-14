package trafficgen

import (
	"context"
	"encoding/binary"
	"math"
	"sync"
	"testing"
	"time"
)

func TestRoundTripProtocolsAndSizes(t *testing.T) {
	cases := []struct {
		name   string
		family byte
		proto  byte
		size   int
		imix   bool
		vlan   uint16
		flows  int
	}{
		{"ipv4_udp_64", 4, ProtoUDP, 64, false, 0, 16},
		{"ipv4_udp_256_vlan", 4, ProtoUDP, 256, false, 100, 32},
		{"ipv4_udp_512", 4, ProtoUDP, 512, false, 0, 8},
		{"ipv4_udp_1500", 4, ProtoUDP, 1500, false, 0, 4},
		{"ipv4_udp_imix", 4, ProtoUDP, 64, true, 0, 12},
		{"ipv4_tcp_imix", 4, ProtoTCP, 64, true, 0, 16},
		{"ipv4_icmp_128", 4, ProtoICMP, 128, false, 0, 8},
		{"ipv4_gre_256", 4, ProtoGRE, 256, false, 0, 8},
		{"ipv4_gre_imix", 4, ProtoGRE, 64, true, 200, 6},
		{"ipv6_udp_128", 6, ProtoUDP, 128, false, 0, 10},
		{"ipv6_udp_imix_vlan", 6, ProtoUDP, 128, true, 300, 6},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mem := NewMemBackend(1024, FaultInjector{})
			defer mem.Close()

			const totalPkts = 240
			gen := NewGenerator(GenConfig{
				Family:         tc.family,
				Proto:          tc.proto,
				PacketSize:     tc.size,
				IMIX:           tc.imix,
				VLAN:           tc.vlan,
				Flows:          tc.flows,
				SrcPortScatter: 4,
				Batch:          32,
				Stamp:          true,
				MaxPackets:     totalPkts,
				SrcIP6:         [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1},
				DstIP6:         [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2},
			}, mem)
			sink := NewSink(mem)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = sink.Run(ctx, 2*time.Second)
			}()

			if err := gen.Run(ctx); err != nil {
				t.Fatalf("generator failed: %v", err)
			}
			deadline := time.Now().Add(time.Second)
			for sink.Received() < totalPkts && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			// Exercise concurrent ActiveSeconds() / Latency() reads under -race.
			_ = sink.ActiveSeconds()
			_ = sink.Latency()
			cancel()
			wg.Wait()

			if got := gen.Sent(); got != totalPkts {
				t.Fatalf("sent=%d want %d", got, totalPkts)
			}
			if got := sink.Valid(); got != totalPkts {
				t.Fatalf("valid=%d recv=%d corrupt=%d foreign=%d want %d",
					got, sink.Received(), sink.Corrupt(), sink.Foreign(), totalPkts)
			}
			if sink.Loss() != 0 || sink.Dup() != 0 || sink.Reorder() != 0 || sink.Corrupt() != 0 || sink.Foreign() != 0 {
				t.Fatalf("unexpected impairments: loss=%d dup=%d reorder=%d corrupt=%d foreign=%d",
					sink.Loss(), sink.Dup(), sink.Reorder(), sink.Corrupt(), sink.Foreign())
			}
			if got := sink.FlowsSeen(); got != uint64(tc.flows) {
				t.Fatalf("flowsSeen=%d want %d", got, tc.flows)
			}
			lat := sink.Latency()
			if !lat.Measured() || lat.Count != totalPkts {
				t.Fatalf("latency count=%d want %d", lat.Count, totalPkts)
			}
		})
	}
}

func TestMandatoryL4ChecksumsValid(t *testing.T) {
	t.Run("ipv4_tcp", func(t *testing.T) {
		mem := NewMemBackend(64, FaultInjector{})
		defer mem.Close()
		gen := NewGenerator(GenConfig{
			Family:     4,
			Proto:      ProtoTCP,
			PacketSize: 128,
			Flows:      4,
			Stamp:      true,
			MaxPackets: 16,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		checked := 0
		for mem.Recv(func(frame []byte, _ int64) {
			l2 := l2Len(frame)
			ip := frame[l2:]
			if ipChecksum(ip[:ip4Len]) != 0 {
				t.Fatalf("invalid IPv4 header checksum")
			}
			tcp := ip[ip4Len:]
			if binary.BigEndian.Uint16(tcp[16:18]) == 0 {
				t.Fatalf("TCP checksum unexpectedly zero")
			}
			if l4ChecksumV4(ip[12:16], ip[16:20], ProtoTCP, tcp) != 0 {
				t.Fatalf("invalid TCP pseudo-header checksum")
			}
			checked++
		}) > 0 {
		}
		if checked != 16 {
			t.Fatalf("checked=%d want 16", checked)
		}
	})

	t.Run("ipv6_udp", func(t *testing.T) {
		mem := NewMemBackend(64, FaultInjector{})
		defer mem.Close()
		gen := NewGenerator(GenConfig{
			Family:     6,
			Proto:      ProtoUDP,
			PacketSize: 128,
			Flows:      4,
			Stamp:      true,
			MaxPackets: 16,
			SrcIP6:     [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1},
			DstIP6:     [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2},
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		checked := 0
		for mem.Recv(func(frame []byte, _ int64) {
			l2 := l2Len(frame)
			ip := frame[l2:]
			udp := ip[ip6Len:]
			if binary.BigEndian.Uint16(udp[6:8]) == 0 {
				t.Fatalf("RFC 8200 forbids zero UDP checksum over IPv6")
			}
			if l4ChecksumV6(ip[8:24], ip[24:40], ProtoUDP, udp) != 0 {
				t.Fatalf("invalid IPv6 UDP checksum")
			}
			checked++
		}) > 0 {
		}
		if checked != 16 {
			t.Fatalf("checked=%d want 16", checked)
		}
	})

	t.Run("ipv4_icmp", func(t *testing.T) {
		mem := NewMemBackend(64, FaultInjector{})
		defer mem.Close()
		gen := NewGenerator(GenConfig{
			Family:     4,
			Proto:      ProtoICMP,
			PacketSize: 128,
			Flows:      4,
			Stamp:      true,
			MaxPackets: 8,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		for mem.Recv(func(frame []byte, _ int64) {
			l2 := l2Len(frame)
			if ipChecksum(frame[l2+ip4Len:]) != 0 {
				t.Fatalf("invalid ICMP checksum")
			}
		}) > 0 {
		}
	})
}

func TestForeignFramesSeparatedFromCorrupt(t *testing.T) {
	sink := NewSink(nil)
	// Plain ARP frame (not XPFT): must increment Foreign, NOT Corrupt.
	arp := make([]byte, 60)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	sink.HandleFrame(arp, 0)
	if sink.Foreign() != 1 || sink.Corrupt() != 0 {
		t.Fatalf("ARP frame: foreign=%d corrupt=%d want 1, 0", sink.Foreign(), sink.Corrupt())
	}

	// Valid XPFT frame with a bit flipped in payload: must increment Corrupt, NOT Foreign.
	tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
	buf := make([]byte, len(tmpl))
	stampPacketV4(buf, tmpl, 0, 0, 0x0a000001, 0x0a000002, 1234, 0, true)
	buf[len(buf)-1] ^= 0x80
	sink.HandleFrame(buf, 0)
	if sink.Corrupt() != 1 || sink.Foreign() != 1 {
		t.Fatalf("bit-flipped XPFT: corrupt=%d foreign=%d want 1, 1", sink.Corrupt(), sink.Foreign())
	}
}

func TestHighFlowCount65535(t *testing.T) {
	mem := NewMemBackend(1024, FaultInjector{})
	defer mem.Close()

	const totalPkts = 65535
	gen := NewGenerator(GenConfig{
		PacketSize: 64,
		Flows:      65535,
		Batch:      256,
		MaxPackets: totalPkts,
	}, mem)
	sink := NewSink(mem)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = sink.Run(ctx, 5*time.Second)
	}()

	if err := gen.Run(ctx); err != nil {
		t.Fatalf("gen.Run: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for sink.Received() < totalPkts && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	wg.Wait()

	if sink.FlowsSeen() != 65535 {
		t.Fatalf("flowsSeen=%d want 65535", sink.FlowsSeen())
	}
	if sink.Loss() != 0 || sink.Corrupt() != 0 {
		t.Fatalf("loss=%d corrupt=%d want 0", sink.Loss(), sink.Corrupt())
	}
}

func TestFaultDetectionLossDupReorderCorrupt(t *testing.T) {
	t.Run("loss", func(t *testing.T) {
		mem := NewMemBackend(512, FaultInjector{DropEvery: 10})
		sink := runFaultCase(t, mem, 100)
		if sink.Loss() != 9 { // pkt 100 is tail drop (caught by sent-valid in harness)
			t.Fatalf("loss=%d want 9 (gaps at 10,20,...,90)", sink.Loss())
		}
		if sink.Corrupt() != 0 {
			t.Fatalf("corrupt=%d want 0", sink.Corrupt())
		}
	})

	t.Run("dup", func(t *testing.T) {
		mem := NewMemBackend(512, FaultInjector{DupEvery: 5})
		sink := runFaultCase(t, mem, 50)
		if sink.Dup() != 10 {
			t.Fatalf("dup=%d want 10", sink.Dup())
		}
		if sink.Loss() != 0 {
			t.Fatalf("loss=%d want 0 on pure dup", sink.Loss())
		}
	})

	t.Run("reorder", func(t *testing.T) {
		mem := NewMemBackend(512, FaultInjector{ReorderEvery: 5})
		sink := runFaultCase(t, mem, 51) // odd tail so last held frame flushes
		if sink.Reorder() == 0 {
			t.Fatalf("expected reorder > 0, got 0")
		}
		// Late out-of-order frames filled their prior gaps -> zero net loss!
		if sink.Loss() != 0 {
			t.Fatalf("reorder must not double-count as permanent loss: loss=%d reorder=%d",
				sink.Loss(), sink.Reorder())
		}
	})

	t.Run("reorder_exact_boundary_multiple_flushes_tail", func(t *testing.T) {
		mem := NewMemBackend(512, FaultInjector{ReorderEvery: 5})
		sink := runFaultCase(t, mem, 10)
		if sink.Valid() != 10 {
			t.Fatalf("valid=%d want 10 (final held reorder frame must not be dropped)", sink.Valid())
		}
		if sink.Loss() != 0 {
			t.Fatalf("loss=%d want 0", sink.Loss())
		}
		if sink.Reorder() != 1 {
			t.Fatalf("reorder=%d want 1 (interior frame 5 reordered behind 6)", sink.Reorder())
		}
		if loss, _ := sink.ReconcileLoss(10); loss != 0 {
			t.Fatalf("reconciled loss=%d want 0", loss)
		}
	})

	t.Run("reorder_flush_on_full_capacity_one_channel", func(t *testing.T) {
		mem := NewMemBackend(1, FaultInjector{ReorderEvery: 2})
		defer mem.Close()

		tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
		f0 := make([]byte, len(tmpl))
		f1 := make([]byte, len(tmpl))
		stampPacketV4(f0, tmpl, 0, 0, 0x0a000001, 0x0a000002, 1234, 0, true)
		stampPacketV4(f1, tmpl, 0, 1, 0x0a000001, 0x0a000002, 1234, 0, true)

		// f0 fills the capacity-1 channel; f1 is held as the reorder boundary.
		n, err := mem.SendBatch([][]byte{f0, f1})
		if err != nil || n != 2 {
			t.Fatalf("SendBatch=(%d, %v) want (2, nil)", n, err)
		}
		// Flush must not block when channel is full; subsequent SendBatch(nil)
		// or zero-progress SendBatch must not lose the flushed frame, and Recv
		// must deliver both f0 and f1.
		mem.Flush()
		if n, err := mem.SendBatch(nil); err != nil || n != 0 {
			t.Fatalf("SendBatch(nil)=(%d, %v) want (0, nil)", n, err)
		}
		if n, err := mem.SendBatch([][]byte{f0}); err != nil || n != 0 {
			t.Fatalf("full SendBatch after Flush=(%d, %v) want (0, nil)", n, err)
		}

		var gotSeqs []uint32
		for mem.Recv(func(frame []byte, _ int64) {
			p := ParsePacket(frame)
			if !p.Valid {
				t.Errorf("invalid frame")
			}
			gotSeqs = append(gotSeqs, p.Seq)
		}) > 0 {
		}
		if len(gotSeqs) != 2 || gotSeqs[0] != 0 || gotSeqs[1] != 1 {
			t.Fatalf("received seqs=%v want [0 1]", gotSeqs)
		}
	})

	t.Run("silent_payload_corruption", func(t *testing.T) {
		mem := NewMemBackend(512, FaultInjector{CorruptEvery: 4})
		sink := runFaultCase(t, mem, 40)
		if sink.Corrupt() != 10 {
			t.Fatalf("corrupt=%d want 10", sink.Corrupt())
		}
	})
}

func runFaultCase(t *testing.T, mem *MemBackend, pkts uint64) *Sink {
	t.Helper()
	defer mem.Close()
	gen := NewGenerator(GenConfig{
		PacketSize: 128,
		Flows:      1,
		Batch:      16,
		MaxPackets: pkts,
	}, mem)
	sink := NewSink(mem)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = sink.Run(ctx, 2*time.Second)
	}()
	if err := gen.Run(ctx); err != nil {
		t.Fatalf("gen.Run: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	cancel()
	wg.Wait()
	return sink
}

func TestLatencyHistogramPercentilesAndSkew(t *testing.T) {
	var h latHist
	for i := 1; i <= 1000; i++ {
		h.add(int64(i) * int64(time.Microsecond))
	}
	st := h.stats()
	if st.Count != 1000 {
		t.Fatalf("count=%d want 1000", st.Count)
	}
	if st.Skewed() {
		t.Fatalf("unexpected clock skew: negative=%d", st.Negative)
	}
	checkBounds := func(name string, got, target time.Duration) {
		t.Helper()
		lo := target * 93 / 100
		hi := target * 107 / 100
		if got < lo || got > hi {
			t.Fatalf("%s=%v outside [%v, %v]", name, got, lo, hi)
		}
	}
	checkBounds("p50", st.P50, 500*time.Microsecond)
	checkBounds("p99", st.P99, 990*time.Microsecond)
	checkBounds("p999", st.P999, 999*time.Microsecond)

	h.add(-5000)
	if !h.stats().Skewed() {
		t.Fatal("negative sample must flag Skewed()")
	}
}

func TestPacerSchedulesWithoutDriftAndRespectsCancel(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var slept time.Duration
	p := &pacer{
		rate: 1000,
		now:  func() time.Time { return now },
		sleepCtx: func(_ context.Context, d time.Duration) bool {
			slept += d
			now = now.Add(d)
			return true
		},
	}
	for i := 0; i < 10; i++ {
		if !p.reserve(context.Background(), 10) {
			t.Fatal("unexpected reserve cancel")
		}
	}
	if slept != 100*time.Millisecond {
		t.Fatalf("slept=%v want 100ms", slept)
	}

	// Real ctx cancellation must abort a slow pacer promptly.
	slow := newPacer(1) // 1 pkt/sec -> 64s for 64 pkts
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if slow.reserve(ctx, 64) {
		t.Fatal("expected slow pacer reserve to return false on ctx cancel")
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Fatalf("pacer did not unblock promptly on cancel: %v", time.Since(start))
	}
}

func TestUDPLoopbackTransport(t *testing.T) {
	rx, err := OpenUDPReceiver("127.0.0.1:0", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("OpenUDPReceiver: %v", err)
	}
	defer rx.Close()

	tx, err := OpenUDPSender(rx.LocalAddr())
	if err != nil {
		t.Fatalf("OpenUDPSender: %v", err)
	}
	defer tx.Close()

	const totalPkts = 120
	sink := NewSink(rx)
	gen := NewGenerator(GenConfig{
		IMIX:       true,
		Proto:      ProtoUDP,
		Flows:      8,
		PPS:        20000,
		Batch:      16,
		Stamp:      true,
		MaxPackets: totalPkts,
	}, tx)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = sink.Run(ctx, 3*time.Second)
	}()

	if err := gen.Run(ctx); err != nil {
		t.Fatalf("gen.Run: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for sink.Received() < totalPkts && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	wg.Wait()

	if sink.Valid() != totalPkts {
		t.Fatalf("udp loopback valid=%d recv=%d corrupt=%d loss=%d want %d",
			sink.Valid(), sink.Received(), sink.Corrupt(), sink.Loss(), totalPkts)
	}
	if !sink.Latency().Measured() {
		t.Fatal("expected latency measurement on loopback")
	}
}

func TestIMIXDistributionWeights(t *testing.T) {
	mem := NewMemBackend(256, FaultInjector{})
	defer mem.Close()

	counts := map[int]int{}
	gen := NewGenerator(GenConfig{
		IMIX:       true,
		Proto:      ProtoUDP,
		Flows:      4,
		Batch:      12,
		MaxPackets: 120,
	}, mem)

	if err := gen.Run(context.Background()); err != nil {
		t.Fatalf("gen.Run: %v", err)
	}
	for mem.Recv(func(frame []byte, _ int64) {
		counts[len(frame)]++
		p := ParsePacket(frame)
		if !p.Valid {
			t.Errorf("invalid frame len=%d", len(frame))
		}
		l2 := l2Len(frame)
		if ipChecksum(frame[l2:l2+ip4Len]) != 0 {
			t.Errorf("bad IPv4 checksum on len=%d (sum=0x%04x)", len(frame),
				binary.BigEndian.Uint16(frame[l2+10:l2+12]))
		}
	}) > 0 {
	}

	if counts[64] != 70 || counts[576] != 40 || counts[1500] != 10 {
		t.Fatalf("IMIX counts=%v want 64:70 576:40 1500:10", counts)
	}
}

func TestGeneratorRejectsUndersizedFixedFramesAndReportsEffectiveIMIX(t *testing.T) {
	badCases := []struct {
		name   string
		family byte
		proto  byte
		vlan   uint16
		size   int
	}{
		{"tcp_64", 4, ProtoTCP, 0, 64},
		{"tagged_udp_64", 4, ProtoUDP, 100, 64},
		{"gre_64", 4, ProtoGRE, 0, 64},
		{"ipv6_udp_64", 6, ProtoUDP, 0, 64},
	}
	for _, tc := range badCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			mem := NewMemBackend(16, FaultInjector{})
			defer mem.Close()
			gen := NewGenerator(GenConfig{
				Family:     tc.family,
				Proto:      tc.proto,
				VLAN:       tc.vlan,
				PacketSize: tc.size,
				MaxPackets: 1,
			}, mem)
			if err := gen.Run(context.Background()); err == nil {
				t.Fatalf("expected Generator.Run to reject undersized frame %d for %s", tc.size, tc.name)
			}
		})
	}

	// Effective IMIX for TCP must match actual transmitted lengths (76/576/1500).
	mem := NewMemBackend(256, FaultInjector{})
	defer mem.Close()
	gen := NewGenerator(GenConfig{
		IMIX:       true,
		Proto:      ProtoTCP,
		Flows:      4,
		Batch:      12,
		MaxPackets: 120,
	}, mem)
	sched, err := gen.EffectiveSizes()
	if err != nil {
		t.Fatalf("EffectiveSizes: %v", err)
	}
	if len(sched) != 12 || sched[0] != 76 || sched[7] != 576 || sched[11] != 1500 {
		t.Fatalf("unexpected TCP IMIX schedule: %v", sched)
	}
	if err := gen.Run(context.Background()); err != nil {
		t.Fatalf("gen.Run: %v", err)
	}
	counts := map[int]int{}
	for mem.Recv(func(frame []byte, _ int64) {
		counts[len(frame)]++
	}) > 0 {
	}
	if counts[76] != 70 || counts[576] != 40 || counts[1500] != 10 {
		t.Fatalf("TCP IMIX counts=%v want 76:70 576:40 1500:10", counts)
	}
}

func TestLowRatePacingNotSuppressedByLargeBatch(t *testing.T) {
	t.Run("controlled_clock_10pps_5s_batch64", func(t *testing.T) {
		mem := NewMemBackend(128, FaultInjector{})
		defer mem.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		origin := time.Unix(1_700_000_000, 0)
		now := origin
		limit := origin.Add(5 * time.Second)

		gen := NewGenerator(GenConfig{
			PacketSize: 64,
			Flows:      4,
			PPS:        10,
			Batch:      64,
		}, mem)
		gen.pacerNew = func(rate float64) *pacer {
			return &pacer{
				rate: rate,
				now:  func() time.Time { return now },
				sleepCtx: func(_ context.Context, d time.Duration) bool {
					if now.Add(d).After(limit) {
						now = limit
						cancel()
						return false
					}
					now = now.Add(d)
					return true
				},
			}
		}

		if err := gen.Run(ctx); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		if got := gen.Sent(); got != 50 {
			t.Fatalf("sent=%d want 50 (10 pps * 5s)", got)
		}
	})

	t.Run("controlled_clock_low_bps_5s_batch64", func(t *testing.T) {
		mem := NewMemBackend(128, FaultInjector{})
		defer mem.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		origin := time.Unix(1_700_000_000, 0)
		now := origin
		limit := origin.Add(5 * time.Second)

		// 10 pps * 64B * 8 bits = 5120 bps over 5s -> 50 packets.
		gen := NewGenerator(GenConfig{
			PacketSize: 64,
			Flows:      4,
			BPS:        5120,
			Batch:      64,
		}, mem)
		gen.pacerNew = func(rate float64) *pacer {
			return &pacer{
				rate: rate,
				now:  func() time.Time { return now },
				sleepCtx: func(_ context.Context, d time.Duration) bool {
					if now.Add(d).After(limit) {
						now = limit
						cancel()
						return false
					}
					now = now.Add(d)
					return true
				},
			}
		}

		if err := gen.Run(ctx); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		if got := gen.Sent(); got != 50 {
			t.Fatalf("sent=%d want 50 (5120 bps * 5s / 64B)", got)
		}
	})

	t.Run("wall_clock_low_pps_and_bps_with_large_batch", func(t *testing.T) {
		// Batch=64 at 20 pps would require 3.2s per full batch (>250ms duration)
		// and previously sent 0 packets.
		mem := NewMemBackend(128, FaultInjector{})
		defer mem.Close()
		gen := NewGenerator(GenConfig{
			PacketSize: 64,
			Flows:      2,
			PPS:        20,
			Batch:      64,
			Duration:   250 * time.Millisecond,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run (PPS): %v", err)
		}
		if got := gen.Sent(); got < 1 || got > 6 {
			t.Fatalf("low-PPS sent=%d want 1..6 over 250ms at 20 pps", got)
		}

		// Equivalent low BPS: 20 pps * 64 bytes * 8 bits = 10240 bps, bounded by ctx deadline.
		memBPS := NewMemBackend(128, FaultInjector{})
		defer memBPS.Close()
		genBPS := NewGenerator(GenConfig{
			PacketSize: 64,
			Flows:      2,
			BPS:        10240,
			Batch:      64,
		}, memBPS)
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		if err := genBPS.Run(ctx); err != nil {
			t.Fatalf("gen.Run (BPS): %v", err)
		}
		if got := genBPS.Sent(); got < 1 || got > 6 {
			t.Fatalf("low-BPS sent=%d want 1..6 over 250ms at 10240 bps", got)
		}
	})

	t.Run("paced_batch_limit_bounds_and_overflow_guard", func(t *testing.T) {
		if got := pacedBatchLimit(64, 100000, 5*time.Second); got != 64 {
			t.Fatalf("high-rate batch=%d want 64", got)
		}
		if got := pacedBatchLimit(64, 10, 5*time.Second); got != 1 {
			t.Fatalf("low-rate batch=%d want 1", got)
		}
		if got := pacedBatchLimit(64, 1000, 50*time.Millisecond); got != 5 {
			t.Fatalf("short-duration batch=%d want 5", got)
		}
		if got := pacedBatchLimit(64, float64(math.MaxUint64), 5*time.Second); got != 64 {
			t.Fatalf("extreme-rate overflow guard batch=%d want 64", got)
		}
		if got := pacedBatchLimit(64, math.NaN(), 5*time.Second); got != 64 {
			t.Fatalf("NaN guard batch=%d want 64", got)
		}
	})
}

func TestSinkReconcileLossTailAndAbsentFlow(t *testing.T) {
	t.Run("missing_final_packet", func(t *testing.T) {
		mem := NewMemBackend(64, FaultInjector{DropEvery: 10})
		sink := runFaultCase(t, mem, 10)
		// Standalone sink sees 0 interior gaps because only packet 10 (tail) dropped.
		if sink.Loss() != 0 {
			t.Fatalf("raw sink.Loss=%d want 0 for pure tail drop", sink.Loss())
		}
		loss, lossPct := sink.ReconcileLoss(10)
		if loss != 1 || lossPct != 10.0 {
			t.Fatalf("ReconcileLoss=(%d, %.4f%%) want (1, 10.0000%%)", loss, lossPct)
		}
	})

	t.Run("interior_plus_tail_no_double_count", func(t *testing.T) {
		mem := NewMemBackend(512, FaultInjector{DropEvery: 10})
		sink := runFaultCase(t, mem, 100)
		if sink.Loss() != 9 {
			t.Fatalf("raw sink.Loss=%d want 9", sink.Loss())
		}
		loss, lossPct := sink.ReconcileLoss(100)
		if loss != 10 || lossPct != 10.0 {
			t.Fatalf("ReconcileLoss=(%d, %.4f%%) want (10, 10.0000%%)", loss, lossPct)
		}
	})

	t.Run("wholly_absent_flow", func(t *testing.T) {
		sink := NewSink(nil)
		tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
		buf := make([]byte, len(tmpl))
		// Generator sent 20 frames across flows 0 and 1 (10 each); deliver only flow 0.
		for seq := uint32(0); seq < 10; seq++ {
			stampPacketV4(buf, tmpl, 0, seq, 0x0a000001, 0x0a000002, 1234, 0, true)
			sink.HandleFrame(buf, 0)
		}
		if sink.Loss() != 0 || sink.FlowsSeen() != 1 {
			t.Fatalf("raw sink loss=%d flows=%d want 0, 1", sink.Loss(), sink.FlowsSeen())
		}
		loss, lossPct := sink.ReconcileLoss(20)
		if loss != 10 || lossPct != 50.0 {
			t.Fatalf("ReconcileLoss=(%d, %.4f%%) want (10, 50.0000%%)", loss, lossPct)
		}
	})

	t.Run("duplicates_do_not_mask_tail_loss", func(t *testing.T) {
		sink := NewSink(nil)
		tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
		buf := make([]byte, len(tmpl))
		// Sent 10 unique frames (seq 0..9); deliver 0..8 plus a duplicate of 0 (tail 9 dropped).
		for seq := uint32(0); seq < 9; seq++ {
			stampPacketV4(buf, tmpl, 0, seq, 0x0a000001, 0x0a000002, 1234, 0, true)
			sink.HandleFrame(buf, 0)
		}
		stampPacketV4(buf, tmpl, 0, 0, 0x0a000001, 0x0a000002, 1234, 0, true)
		sink.HandleFrame(buf, 0)

		if sink.Valid() != 10 || sink.Dup() != 1 {
			t.Fatalf("valid=%d dup=%d want 10, 1", sink.Valid(), sink.Dup())
		}
		loss, lossPct := sink.ReconcileLoss(10)
		if loss != 1 || lossPct != 10.0 {
			t.Fatalf("ReconcileLoss=(%d, %.4f%%) want (1, 10.0000%%)", loss, lossPct)
		}
	})

	t.Run("corrupted_tail_counted_consistently", func(t *testing.T) {
		mem := NewMemBackend(128, FaultInjector{CorruptEvery: 4})
		sink := runFaultCase(t, mem, 40)
		if sink.Corrupt() != 10 {
			t.Fatalf("corrupt=%d want 10", sink.Corrupt())
		}
		loss, lossPct := sink.ReconcileLoss(40)
		if loss != 10 || lossPct != 25.0 {
			t.Fatalf("ReconcileLoss=(%d, %.4f%%) want (10, 25.0000%%)", loss, lossPct)
		}
	})
}

func TestSinkSequenceWrapAround(t *testing.T) {
	tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
	deliver := func(sink *Sink, flow uint16, seq uint32) {
		buf := make([]byte, len(tmpl))
		stampPacketV4(buf, tmpl, flow, seq, 0x0a000001, 0x0a000002, 1234, 0, true)
		sink.HandleFrame(buf, 0)
	}

	t.Run("contiguous_wrap_no_false_reorder_or_loss", func(t *testing.T) {
		sink := NewSink(nil)
		sink.flowState[0] = flowSeqState{
			last:        math.MaxUint32 - 2,
			seenMask:    1,
			initialized: true,
		}
		for _, seq := range []uint32{math.MaxUint32 - 1, math.MaxUint32, 0, 1, 2} {
			deliver(sink, 0, seq)
		}
		if sink.Loss() != 0 || sink.Reorder() != 0 || sink.Dup() != 0 {
			t.Fatalf("contiguous wrap got loss=%d reorder=%d dup=%d want 0,0,0",
				sink.Loss(), sink.Reorder(), sink.Dup())
		}
		if sink.flowState[0].last != 2 {
			t.Fatalf("last=%d want 2", sink.flowState[0].last)
		}
	})

	t.Run("missing_and_late_zero_plus_duplicates_across_wrap", func(t *testing.T) {
		sink := NewSink(nil)
		sink.flowState[0] = flowSeqState{
			last:        math.MaxUint32 - 2,
			seenMask:    1,
			initialized: true,
		}
		deliver(sink, 0, math.MaxUint32-1)
		deliver(sink, 0, math.MaxUint32)
		// Skip 0 and deliver 1: must detect 1 gap across wrap.
		deliver(sink, 0, 1)
		if sink.Loss() != 1 || sink.Reorder() != 0 || sink.Dup() != 0 {
			t.Fatalf("after missing 0: loss=%d reorder=%d dup=%d want 1,0,0",
				sink.Loss(), sink.Reorder(), sink.Dup())
		}
		// Late arrival of 0 reconciles loss back to 0 and counts 1 reorder.
		deliver(sink, 0, 0)
		if sink.Loss() != 0 || sink.Reorder() != 1 || sink.Dup() != 0 {
			t.Fatalf("after late 0: loss=%d reorder=%d dup=%d want 0,1,0",
				sink.Loss(), sink.Reorder(), sink.Dup())
		}
		// Duplicates straddling wrap (MaxUint32, 0, 1) must all register as dup.
		deliver(sink, 0, math.MaxUint32)
		deliver(sink, 0, 0)
		deliver(sink, 0, 1)
		if sink.Dup() != 3 || sink.Loss() != 0 || sink.Reorder() != 1 {
			t.Fatalf("after wrap dups: dup=%d loss=%d reorder=%d want 3,0,1",
				sink.Dup(), sink.Loss(), sink.Reorder())
		}
		// Post-wrap genuine gap (skip 2, deliver 3) must still be detected.
		deliver(sink, 0, 3)
		if sink.Loss() != 1 {
			t.Fatalf("post-wrap gap loss=%d want 1", sink.Loss())
		}
	})

	t.Run("ambiguity_bound_half_space_no_overflow", func(t *testing.T) {
		sink := NewSink(nil)
		sink.flowState[0] = flowSeqState{
			last:        100,
			seenMask:    1,
			initialized: true,
		}
		// Exactly 2^31 ahead/behind (diff == math.MinInt32): treated as out-of-window reorder, no loss spike.
		deliver(sink, 0, 100+uint32(1<<31))
		if sink.Loss() != 0 || sink.Reorder() != 1 {
			t.Fatalf("half-space bound: loss=%d reorder=%d want 0,1", sink.Loss(), sink.Reorder())
		}
		if sink.flowState[0].last != 100 {
			t.Fatalf("half-space bound mutated last=%d want 100", sink.flowState[0].last)
		}
	})
}

func TestMemBackendRetryPreservesDeterministicFaultPositions(t *testing.T) {
	tmpl := buildTemplateV4(ProtoUDP, 64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1234, 5201, 0)
	makeFrames := func(count int) [][]byte {
		out := make([][]byte, count)
		for i := 0; i < count; i++ {
			b := make([]byte, len(tmpl))
			stampPacketV4(b, tmpl, 0, uint32(i), 0x0a000001, 0x0a000002, 1234, 0, true)
			out[i] = b
		}
		return out
	}

	type frameObs struct {
		valid bool
		seq   uint32
	}
	collect := func(mem *MemBackend) []frameObs {
		var obs []frameObs
		for mem.Recv(func(frame []byte, _ int64) {
			p := ParsePacket(frame)
			obs = append(obs, frameObs{valid: p.Valid, seq: p.Seq})
		}) > 0 {
		}
		return obs
	}

	cases := []struct {
		name  string
		fault FaultInjector
		count int
	}{
		{"corrupt_every_3", FaultInjector{CorruptEvery: 3}, 9},
		{"drop_every_3", FaultInjector{DropEvery: 3}, 9},
		{"reorder_every_3", FaultInjector{ReorderEvery: 3}, 9},
		{"dup_every_3", FaultInjector{DupEvery: 3}, 9},
		{"reorder_and_dup", FaultInjector{ReorderEvery: 3, DupEvery: 2}, 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames := makeFrames(tc.count)

			// Baseline: uncontended queue with zero short-write retries.
			baseMem := NewMemBackend(64, tc.fault)
			defer baseMem.Close()
			if n, err := baseMem.SendBatch(frames); err != nil || n != len(frames) {
				t.Fatalf("baseline SendBatch=(%d, %v) want (%d, nil)", n, err, len(frames))
			}
			baseMem.Flush()
			want := collect(baseMem)

			// Contended: capacity-1 queue forcing multiple failed retries on every step.
			retryMem := NewMemBackend(1, tc.fault)
			defer retryMem.Close()
			var got []frameObs
			shortWrites := 0
			for off := 0; off < len(frames); {
				n, err := retryMem.SendBatch(frames[off:])
				if err != nil {
					t.Fatalf("retry SendBatch: %v", err)
				}
				off += n
				if off < len(frames) {
					// Force an additional zero-progress retry while queue is full.
					z, err := retryMem.SendBatch(frames[off:])
					if err != nil {
						t.Fatalf("forced full retry SendBatch: %v", err)
					}
					if z == 0 {
						shortWrites++
					} else {
						off += z
					}
					got = append(got, collect(retryMem)...)
				}
			}
			retryMem.Flush()
			got = append(got, collect(retryMem)...)

			if shortWrites == 0 {
				t.Fatal("test did not exercise any zero-progress backpressure retries")
			}
			if len(got) != len(want) {
				t.Fatalf("obs len=%d want %d (got=%v want=%v)", len(got), len(want), got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("position %d mismatch: got=%+v want=%+v\nfull got=%v\nfull want=%v",
						i, got[i], want[i], got, want)
				}
			}
		})
	}
}
