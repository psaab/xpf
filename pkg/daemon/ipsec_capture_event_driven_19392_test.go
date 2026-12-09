package daemon

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/nfqueue"
)

type testZoneSnapshot19392 struct{}

func (testZoneSnapshot19392) ResolveSTN(stn string) nfqueue.ZoneResolution {
	return nfqueue.ZoneResolution{ZoneID: 1, IfID: 7, Reason: nfqueue.ZoneReasonZoned}
}
func (testZoneSnapshot19392) Generations() (uint64, uint32) { return 1, 1 }
func (testZoneSnapshot19392) Current() bool                 { return true }
func (testZoneSnapshot19392) ValidateOrigin(nfqueue.CaptureOrigin) nfqueue.ZoneReason {
	return nfqueue.ZoneReasonZoned
}

type actorMockReinjectServer19392 struct {
	submitPath   string
	completePath string
	submitLn     net.Listener
	completeLn   net.Listener
	stopCh       chan struct{}
	stopOnce     sync.Once
	wg           sync.WaitGroup

	mu          sync.Mutex
	ready       [][]byte
	readyNotify chan struct{}
}

func startActorMockReinjectServer19392(t *testing.T) *actorMockReinjectServer19392 {
	t.Helper()
	dir, err := os.MkdirTemp("", "xpf19392-daemon-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	submitPath := filepath.Join(dir, "reinject-submit.sock")
	completePath := filepath.Join(dir, "reinject-complete.sock")
	submitLn, err := net.Listen("unix", submitPath)
	if err != nil {
		t.Fatal(err)
	}
	completeLn, err := net.Listen("unix", completePath)
	if err != nil {
		_ = submitLn.Close()
		t.Fatal(err)
	}
	s := &actorMockReinjectServer19392{
		submitPath:   submitPath,
		completePath: completePath,
		submitLn:     submitLn,
		completeLn:   completeLn,
		stopCh:       make(chan struct{}),
		readyNotify:  make(chan struct{}, 1),
	}
	s.wg.Add(2)
	go s.serveSubmit()
	go s.serveComplete()
	t.Cleanup(s.Close)
	return s
}

func (s *actorMockReinjectServer19392) Close() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		_ = s.submitLn.Close()
		_ = s.completeLn.Close()
	})
	s.wg.Wait()
}

func readFramed19392(conn net.Conn) (byte, []byte, error) {
	var hdr [4]byte
	for off := 0; off < 4; {
		n, err := conn.Read(hdr[off:])
		if n > 0 {
			off += n
		}
		if err != nil {
			return 0, nil, err
		}
	}
	length := binary.BigEndian.Uint32(hdr[:])
	body := make([]byte, length)
	for off := 0; off < int(length); {
		n, err := conn.Read(body[off:])
		if n > 0 {
			off += n
		}
		if err != nil {
			return 0, nil, err
		}
	}
	return body[0], body[1:], nil
}

func writeFramed19392(conn net.Conn, typ byte, payload []byte) error {
	buf := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(1+len(payload)))
	buf[4] = typ
	copy(buf[5:], payload)
	for len(buf) > 0 {
		n, err := conn.Write(buf)
		if n > 0 {
			buf = buf[n:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *actorMockReinjectServer19392) serveSubmit() {
	defer s.wg.Done()
	for {
		conn, err := s.submitLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			go func() {
				<-s.stopCh
				_ = c.Close()
			}()
			for {
				typ, payload, err := readFramed19392(c)
				if err != nil {
					return
				}
				if typ != 1 { // MSG_SUBMIT_BATCH
					continue
				}
				n := int(binary.BigEndian.Uint16(payload[:2]))
				off := 2
				admit := make([]byte, 2+n*34)
				binary.BigEndian.PutUint16(admit[:2], uint16(n))
				comp := make([]byte, 2+n*37)
				binary.BigEndian.PutUint16(comp[:2], uint16(n))
				for i := 0; i < n; i++ {
					reqID := binary.BigEndian.Uint64(payload[off : off+8])
					off += 8
					permitEpoch := binary.BigEndian.Uint64(payload[off : off+8])
					off += 8
					queueEpoch := binary.BigEndian.Uint64(payload[off : off+8])
					off += 8
					queueNum := binary.BigEndian.Uint16(payload[off : off+2])
					off += 2
					off += 8 // flowTag
					off++    // flags
					family := payload[off]
					off++
					hook := payload[off]
					off++
					ifindex := binary.BigEndian.Uint32(payload[off : off+4])
					off += 4
					ownerLen := int(payload[off])
					off += 1 + ownerLen
					stnLen := int(payload[off])
					off += 1 + stnLen
					dataLen := binary.BigEndian.Uint32(payload[off : off+4])
					off += 4 + int(dataLen) + 81 // P-MECH tail

					aoff := 2 + i*34
					binary.BigEndian.PutUint64(admit[aoff:aoff+8], reqID)
					binary.BigEndian.PutUint64(admit[aoff+8:aoff+16], permitEpoch)
					binary.BigEndian.PutUint64(admit[aoff+16:aoff+24], queueEpoch)
					binary.BigEndian.PutUint16(admit[aoff+24:aoff+26], queueNum)
					admit[aoff+26] = family
					admit[aoff+27] = hook
					binary.BigEndian.PutUint32(admit[aoff+28:aoff+32], ifindex)
					admit[aoff+32] = 1
					admit[aoff+33] = 0

					coff := 2 + i*37
					binary.BigEndian.PutUint64(comp[coff:coff+8], reqID)
					binary.BigEndian.PutUint64(comp[coff+8:coff+16], permitEpoch)
					binary.BigEndian.PutUint64(comp[coff+16:coff+24], queueEpoch)
					binary.BigEndian.PutUint16(comp[coff+24:coff+26], queueNum)
					comp[coff+26] = family
					comp[coff+27] = hook
					binary.BigEndian.PutUint32(comp[coff+28:coff+32], ifindex)
					comp[coff+32] = 1 // Written
					binary.BigEndian.PutUint32(comp[coff+33:coff+37], dataLen)
				}
				s.mu.Lock()
				s.ready = append(s.ready, comp)
				s.mu.Unlock()
				select {
				case s.readyNotify <- struct{}{}:
				default:
				}
				if err := writeFramed19392(c, 11, admit); err != nil {
					return
				}
			}
		}(conn)
	}
}

func (s *actorMockReinjectServer19392) serveComplete() {
	defer s.wg.Done()
	for {
		conn, err := s.completeLn.Accept()
		if err != nil {
			return
		}
		done := make(chan struct{})
		go func(c net.Conn) {
			select {
			case <-s.stopCh:
				_ = c.Close()
			case <-done:
			}
		}(conn)
		for {
			s.mu.Lock()
			var frame []byte
			if len(s.ready) > 0 {
				frame = s.ready[0]
				s.ready = s.ready[1:]
			}
			s.mu.Unlock()
			if frame == nil {
				select {
				case <-s.stopCh:
					close(done)
					_ = conn.Close()
					return
				case <-s.readyNotify:
					continue
				}
			}
			if err := writeFramed19392(conn, 12, frame); err != nil {
				break
			}
			var ack [1]byte
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := conn.Read(ack[:]); err != nil || ack[0] != 0xAC {
				break
			}
		}
		close(done)
		_ = conn.Close()
	}
}

// TestIpsecCaptureActorEventDrivenSingleFlowAndMultiTunnel19392 verifies #19392
// end-to-end through the real IpsecCapturePipeline actor and a real
// SocketReinjectSubmitter: single-flow throughput must break far past the old
// ~1 kpps 1ms-ticker ceiling, and a deny-only flood on Tunnel A must not starve
// legitimate FORWARD packets on Tunnel B.
func TestIpsecCaptureActorEventDrivenSingleFlowAndMultiTunnel19392(t *testing.T) {
	origVerdict := ipsecCapturePacketVerdict
	ipsecCapturePacketVerdict = func(*nfqueue.Packet, nfqueue.Verdict) error { return nil }
	t.Cleanup(func() { ipsecCapturePacketVerdict = origVerdict })

	srv := startActorMockReinjectServer19392(t)
	submitter, err := nfqueue.NewSocketReinjectSubmitter(srv.submitPath, srv.completePath)
	if err != nil {
		t.Fatal(err)
	}
	defer submitter.Close()

	sup := newIpsecSupervisor()
	sup.permit.Store(&permitRecord{state: ipsecPermitOpen, permitEpoch: 1})
	sup.registerEmissionGateEpoch(1000, ipsecGateForward, 1)
	sup.registerEmissionGateEpoch(1001, ipsecGateInput, 2)

	registry := new(nfqueue.OriginRegistry)
	if err := registry.Register(1000, nfqueue.CaptureOrigin{
		Family: nfqueue.CaptureFamilyInet, Hook: nfqueue.CaptureHookForward,
		Owner: "vpn-good", STN: "st0.1", OwnedIfindex: 7,
	}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(1001, nfqueue.CaptureOrigin{
		Family: nfqueue.CaptureFamilyInet, Hook: nfqueue.CaptureHookInput,
		Owner: "vpn-flood", STN: "st0.2", OwnedIfindex: 8,
	}); err != nil {
		t.Fatal(err)
	}

	actor, err := NewIpsecCapturePipeline(IpsecCapturePipelineConfig{
		Supervisor:  sup,
		Registry:    registry,
		QueueEpochs: map[uint16]uint64{1000: 1, 1001: 2},
		Pipeline: nfqueue.CapturePipelineConfig{
			Phase:           nfqueue.PipelineEnforcing,
			HandoffCap:      16384,
			BatchCap:        64,
			MaxFlowInFlight: nfqueue.DefaultProductionMaxFlowInFlight,
			AckDeadline:     250 * time.Millisecond,
			Submitter:       submitter,
			ZoneEvaluator:   nfqueue.DefaultZoneEvaluator{},
			ZoneSnapshot:    testZoneSnapshot19392{},
		},
	})
	if err != nil {
		t.Fatalf("NewIpsecCapturePipeline: %v", err)
	}
	if err := actor.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := actor.Stop(); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	// Subtest 1: Single 5-tuple flow — 256 packets driven purely by the actor.
	// On the old 1ms ticker + 1-in-flight actor, 256 packets require >=256ms.
	const singleFlowPackets = 256
	payload := make([]byte, 64)
	payload[0] = 0x45
	t0 := time.Now()
	for i := 1; i <= singleFlowPackets; i++ {
		pkt := nfqueue.NewTestPacket(1000, uint32(i), 2, 2, 7, payload)
		if err := actor.Enqueue(nfqueue.CaptureFrame{
			Packet:             pkt,
			FlowKey:            "single-5tuple-flow",
			Generation:         1,
			SnapshotGeneration: 1,
			ConfigGeneration:   1,
			FIBGeneration:      1,
			QueueNumber:        1000,
			QueueEpoch:         1,
		}); err != nil {
			t.Fatalf("Enqueue single-flow %d: %v", i, err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for actor.Status().Counters.Written < singleFlowPackets {
		if time.Now().After(deadline) {
			t.Fatalf("single-flow timed out: stats=%+v", actor.Status().Counters)
		}
		time.Sleep(500 * time.Microsecond)
	}
	singleElapsed := time.Since(t0)
	singleKPPS := float64(singleFlowPackets) / singleElapsed.Seconds() / 1000.0
	t.Logf("single-flow %d pkts via real actor + SocketReinjectSubmitter: elapsed=%v (%.1f kpps)",
		singleFlowPackets, singleElapsed, singleKPPS)
	if singleElapsed >= 150*time.Millisecond {
		t.Fatalf("single-flow %d packets took %v (>=150ms, %.1f kpps); actor is still ticker/polling paced",
			singleFlowPackets, singleElapsed, singleKPPS)
	}

	// Subtest 2: Multi-tunnel — concurrent deny-only flood on Tunnel 2 while
	// Tunnel 1 streams legitimate FORWARD packets.
	const floodPackets = 2000
	const goodPackets = 200
	beforeWritten := actor.Status().Counters.Written
	tMulti := time.Now()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= floodPackets; i++ {
			pkt := nfqueue.NewTestPacket(1001, uint32(10000+i), 2, 1, 8, payload)
			_ = actor.Enqueue(nfqueue.CaptureFrame{
				Packet:             pkt,
				FlowKey:            fmt.Sprintf("flood-flow-%d", i%32),
				Generation:         1,
				SnapshotGeneration: 1,
				ConfigGeneration:   1,
				FIBGeneration:      1,
				QueueNumber:        1001,
				QueueEpoch:         2,
			})
		}
	}()
	for i := 1; i <= goodPackets; i++ {
		pkt := nfqueue.NewTestPacket(1000, uint32(20000+i), 2, 2, 7, payload)
		if err := actor.Enqueue(nfqueue.CaptureFrame{
			Packet:             pkt,
			FlowKey:            fmt.Sprintf("good-flow-%d", i%8),
			Generation:         1,
			SnapshotGeneration: 1,
			ConfigGeneration:   1,
			FIBGeneration:      1,
			QueueNumber:        1000,
			QueueEpoch:         1,
		}); err != nil {
			t.Fatalf("legitimate Tunnel 1 packet %d refused during flood: %v", i, err)
		}
	}
	wg.Wait()
	deadline = time.Now().Add(2 * time.Second)
	for actor.Status().Counters.Written < beforeWritten+goodPackets {
		if time.Now().After(deadline) {
			t.Fatalf("multi-tunnel timed out: stats=%+v", actor.Status().Counters)
		}
		time.Sleep(500 * time.Microsecond)
	}
	multiElapsed := time.Since(tMulti)
	stats := actor.Status().Counters
	t.Logf("multi-tunnel (%d flood + %d forward): elapsed=%v stats=%+v", floodPackets, goodPackets, multiElapsed, stats)
	if stats.Uncertain != 0 {
		t.Fatalf("unexpected Uncertain=%d during multi-tunnel test", stats.Uncertain)
	}
	if multiElapsed >= 200*time.Millisecond {
		t.Fatalf("multi-tunnel burst took %v (>=200ms); deny flood stalled actor", multiElapsed)
	}
}

// TestIpsecCaptureActorBurstCapAndMultiTunnelHandoffSaturation19392 verifies:
//  1. A burst exceeding actorBurstRounds*actorDrainBatch (4096) continues
//     draining immediately without parking for the 50ms idle sweep interval.
//  2. Under a tight HandoffCap (512), a deny-only flood on Tunnel A saturating
//     its share causes HandoffRefusals on Tunnel A while Tunnel B's legitimate
//     FORWARD frames experience zero refusals, zero Uncertain, and complete all
//     frames cleanly through the real actor + SocketReinjectSubmitter.
func TestIpsecCaptureActorBurstCapAndMultiTunnelHandoffSaturation19392(t *testing.T) {
	origVerdict := ipsecCapturePacketVerdict
	ipsecCapturePacketVerdict = func(*nfqueue.Packet, nfqueue.Verdict) error { return nil }
	t.Cleanup(func() { ipsecCapturePacketVerdict = origVerdict })

	t.Run("burst_over_4096_no_50ms_stall", func(t *testing.T) {
		sup := newIpsecSupervisor()
		sup.permit.Store(&permitRecord{state: ipsecPermitOpen, permitEpoch: 1})
		sup.registerEmissionGateEpoch(1001, ipsecGateInput, 1)

		registry := new(nfqueue.OriginRegistry)
		if err := registry.Register(1001, nfqueue.CaptureOrigin{
			Family: nfqueue.CaptureFamilyInet, Hook: nfqueue.CaptureHookInput,
			Owner: "vpn-burst", STN: "st0.1", OwnedIfindex: 8,
		}); err != nil {
			t.Fatal(err)
		}

		actor, err := NewIpsecCapturePipeline(IpsecCapturePipelineConfig{
			Supervisor:  sup,
			Registry:    registry,
			QueueEpochs: map[uint16]uint64{1001: 1},
			Pipeline: nfqueue.CapturePipelineConfig{
				Phase:         nfqueue.PipelineEnforcing,
				HandoffCap:    8192,
				BatchCap:      64,
				ZoneEvaluator: nfqueue.DefaultZoneEvaluator{},
				ZoneSnapshot:  testZoneSnapshot19392{},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Pre-load 5000 frames (> 16 * 256 = 4096 burst cap) before Start so
		// the actor's very first wakeup must exceed one burst pass.
		const burstTotal = 5000
		payload := make([]byte, 64)
		payload[0] = 0x45
		for i := 1; i <= burstTotal; i++ {
			pkt := nfqueue.NewTestPacket(1001, uint32(i), 2, 1, 8, payload)
			if err := actor.Enqueue(nfqueue.CaptureFrame{
				Packet: pkt, FlowKey: fmt.Sprintf("burst-%d", i%64),
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 1001, QueueEpoch: 1,
			}); err != nil {
				t.Fatalf("Enqueue %d: %v", i, err)
			}
		}

		t0 := time.Now()
		if err := actor.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = actor.Stop() }()

		deadline := t0.Add(time.Second)
		for actor.Status().Counters.Dropped < burstTotal {
			if time.Now().After(deadline) {
				t.Fatalf("burst timed out: stats=%+v", actor.Status().Counters)
			}
			time.Sleep(200 * time.Microsecond)
		}
		elapsed := time.Since(t0)
		t.Logf("actor drained %d pre-queued frames in %v", burstTotal, elapsed)
		// Strictly < 50ms actorIdleSweepInterval (minus margin) proves the
		// actor did not park for 50ms after exhausting actorBurstRounds (4096).
		if elapsed >= 45*time.Millisecond {
			t.Fatalf("draining %d frames took %v (>=45ms); actor stalled on 50ms idle sweep after burst cap", burstTotal, elapsed)
		}
	})

	t.Run("multi_tunnel_handoff_saturation_end_to_end", func(t *testing.T) {
		srv := startActorMockReinjectServer19392(t)
		submitter, err := nfqueue.NewSocketReinjectSubmitter(srv.submitPath, srv.completePath)
		if err != nil {
			t.Fatal(err)
		}
		defer submitter.Close()

		sup := newIpsecSupervisor()
		sup.permit.Store(&permitRecord{state: ipsecPermitOpen, permitEpoch: 1})
		sup.registerEmissionGateEpoch(1000, ipsecGateForward, 1)
		sup.registerEmissionGateEpoch(1001, ipsecGateInput, 2)

		registry := new(nfqueue.OriginRegistry)
		if err := registry.Register(1000, nfqueue.CaptureOrigin{
			Family: nfqueue.CaptureFamilyInet, Hook: nfqueue.CaptureHookForward,
			Owner: "vpn-good", STN: "st0.1", OwnedIfindex: 7,
		}); err != nil {
			t.Fatal(err)
		}
		if err := registry.Register(1001, nfqueue.CaptureOrigin{
			Family: nfqueue.CaptureFamilyInet, Hook: nfqueue.CaptureHookInput,
			Owner: "vpn-flood", STN: "st0.2", OwnedIfindex: 8,
		}); err != nil {
			t.Fatal(err)
		}

		const tightCap = 512
		actor, err := NewIpsecCapturePipeline(IpsecCapturePipelineConfig{
			Supervisor:  sup,
			Registry:    registry,
			QueueEpochs: map[uint16]uint64{1000: 1, 1001: 2},
			Pipeline: nfqueue.CapturePipelineConfig{
				Phase:           nfqueue.PipelineEnforcing,
				HandoffCap:      tightCap,
				BatchCap:        64,
				MaxFlowInFlight: nfqueue.DefaultProductionMaxFlowInFlight,
				AckDeadline:     250 * time.Millisecond,
				Submitter:       submitter,
				ZoneEvaluator:   nfqueue.DefaultZoneEvaluator{},
				ZoneSnapshot:    testZoneSnapshot19392{},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		payload := make([]byte, 64)
		payload[0] = 0x45
		// Saturate Tunnel A past tightCap before Start so HandoffRefusals > 0
		// is guaranteed, then enqueue Tunnel B's legitimate FORWARD burst into
		// its guaranteed reservation before starting the actor.
		floodRefused := 0
		for i := 1; i <= tightCap*2; i++ {
			pkt := nfqueue.NewTestPacket(1001, uint32(10000+i), 2, 1, 8, payload)
			if err := actor.Enqueue(nfqueue.CaptureFrame{
				Packet: pkt, FlowKey: fmt.Sprintf("sat-flood-%d", i%16),
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 1001, QueueEpoch: 2,
			}); err != nil {
				floodRefused++
			}
		}
		if floodRefused == 0 {
			t.Fatal("expected Tunnel A flood to saturate tight HandoffCap")
		}

		const goodPackets = 64
		for i := 1; i <= goodPackets; i++ {
			pkt := nfqueue.NewTestPacket(1000, uint32(20000+i), 2, 2, 7, payload)
			if err := actor.Enqueue(nfqueue.CaptureFrame{
				Packet: pkt, FlowKey: fmt.Sprintf("sat-good-%d", i%8),
				Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1, FIBGeneration: 1,
				QueueNumber: 1000, QueueEpoch: 1,
			}); err != nil {
				t.Fatalf("legitimate Tunnel B packet %d refused despite saturated Tunnel A: %v", i, err)
			}
		}

		if err := actor.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = actor.Stop() }()

		deadline := time.Now().Add(2 * time.Second)
		for actor.Status().Counters.Written < goodPackets {
			if time.Now().After(deadline) {
				t.Fatalf("saturated multi-tunnel actor timed out: stats=%+v", actor.Status().Counters)
			}
			time.Sleep(500 * time.Microsecond)
		}
		stats := actor.Status().Counters
		if stats.HandoffRefusals == 0 {
			t.Fatalf("expected non-zero HandoffRefusals from Tunnel A saturation, got %+v", stats)
		}
		if stats.Uncertain != 0 || stats.Written != goodPackets {
			t.Fatalf("unexpected stats=%+v, want Uncertain=0 Written=%d", stats, goodPackets)
		}
	})
}
