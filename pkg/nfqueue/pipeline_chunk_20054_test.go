package nfqueue

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func largePayloadTestPacket20054(queue uint16, id uint32, size int) *Packet {
	q := &Queue{id: int(queue), fd: -1}
	buf := make([]byte, size)
	buf[0] = 0x45
	buf[1] = byte(id)
	return &Packet{
		q: q, id: id, queueID: queue, payload: buf,
		nfgenFamily: 2, hook: 2, indevIfindex: 7,
		recvTime: time.Now(),
	}
}

// TestReinjectEncodedFrameBytesMatchesWire20054 pins the byte-size estimator
// used by chunking against encodeSubmitBatch's actual output (#20054).
func TestReinjectEncodedFrameBytesMatchesWire20054(t *testing.T) {
	frame := AdjudicatedFrame{
		Frame: CaptureFrame{
			Packet:  largePayloadTestPacket20054(77, 1, 61700),
			FlowKey: "flow-size-pin",
		},
		Origin: CaptureOrigin{
			Family: CaptureFamilyInet, Hook: CaptureHookForward,
			Owner: "owner-alpha", STN: "st0", OwnedIfindex: 7,
		},
		Lease:           ReinjectLease{RequestID: 1, PermitEpoch: 1, QueueNumber: 77, QueueEpoch: 1},
		DeadlineMonoNS:  pipelineTestMonotonicDeadline(t, time.Second),
		DeadlineClockID: reinjectDeadlineClockMonotonic,
	}
	raw, err := encodeSubmitBatch([]AdjudicatedFrame{frame})
	if err != nil {
		t.Fatalf("encodeSubmitBatch: %v", err)
	}
	want := len(raw) - 2 // subtract 2-byte batch frame count
	if got := reinjectEncodedFrameBytes(frame); got != want {
		t.Fatalf("reinjectEncodedFrameBytes = %d, want exact wire frame length %d", got, want)
	}
}

// TestReinjectChunking17LargeFrames20054 feeds 17 x 61,700-byte frames from
// owner-a plus one small frame from owner-b through CapturePipeline onto a
// live AF_UNIX SocketReinjectSubmitter and verifies that every chunk stays
// <= 1 MiB, all 18 frames are admitted on a single submit connection without
// stream reset, and a direct over-cap SubmitAdjudicated call rejects locally
// without closing the socket (#20054).
func TestReinjectChunking17LargeFrames20054(t *testing.T) {
	dir := t.TempDir()
	submitPath := filepath.Join(dir, "s.sock")
	completePath := filepath.Join(dir, "c.sock")

	ln, err := net.Listen("unix", submitPath)
	if err != nil {
		t.Fatalf("listen submit: %v", err)
	}
	defer ln.Close()
	cln, err := net.Listen("unix", completePath)
	if err != nil {
		t.Fatalf("listen complete: %v", err)
	}
	defer cln.Close()

	var acceptedConns atomic.Int32
	var batchesReceived atomic.Int32
	var framesAdmitted atomic.Int32
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			acceptedConns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				for {
					typ, payload, err := readReinjectMessage(c)
					if err != nil {
						return
					}
					if typ != reinjectMsgSubmitBatch {
						continue
					}
					if len(payload)+1 > reinjectMaxMessage {
						return
					}
					batchesReceived.Add(1)
					count := int(binary.BigEndian.Uint16(payload[:2]))
					off := 2
					resp := make([]byte, 2)
					binary.BigEndian.PutUint16(resp, uint16(count))
					for i := 0; i < count; i++ {
						reqID := binary.BigEndian.Uint64(payload[off : off+8])
						permit := binary.BigEndian.Uint64(payload[off+8 : off+16])
						qEpoch := binary.BigEndian.Uint64(payload[off+16 : off+24])
						qNum := binary.BigEndian.Uint16(payload[off+24 : off+26])
						// skip flowTag(8), flags(1)
						family := payload[off+35]
						hook := payload[off+36]
						ownedIf := binary.BigEndian.Uint32(payload[off+37 : off+41])
						ownerLen := int(payload[off+41])
						off += 42 + ownerLen
						stnLen := int(payload[off])
						off += 1 + stnLen
						dataLen := int(binary.BigEndian.Uint32(payload[off : off+4]))
						off += 4 + dataLen + reinjectSubmitPMechTailLen

						putU64(&resp, reqID)
						putU64(&resp, permit)
						putU64(&resp, qEpoch)
						putU16(&resp, qNum)
						resp = append(resp, family, hook)
						putU32(&resp, ownedIf)
						resp = append(resp, 1, reinjectAdmitOK)
						framesAdmitted.Add(1)
					}
					if err := writeReinjectMessage(c, reinjectMsgAdmit, resp, time.Second); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	var reg OriginRegistry
	if err := reg.Register(77, CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st0", OwnedIfindex: 7}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(78, CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-b", STN: "st1", OwnedIfindex: 8}); err != nil {
		t.Fatal(err)
	}

	sub, err := NewSocketReinjectSubmitter(submitPath, completePath)
	if err != nil {
		t.Fatalf("NewSocketReinjectSubmitter: %v", err)
	}
	sub.timeout = time.Second
	defer sub.Close()

	sink := &pipelineTestSink{}
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      &reg,
		Phase:         PipelineEnforcing,
		Sink:          sink,
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		LeaseMinter:   &queueScopedMinter{},
		Submitter:     sub,
		HandoffCap:    64,
		BatchCap:      64,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue 17 x 61,700-byte frames for owner-a (~1.05 MiB combined) plus 1 small frame for owner-b.
	for i := 0; i < 17; i++ {
		if err := p.Enqueue(CaptureFrame{
			Packet: largePayloadTestPacket20054(77, uint32(i+1), 61700), FlowKey: "big-flow-" + string(rune('a'+i)),
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1,
			FIBGeneration: 1, QueueNumber: 77, QueueEpoch: 10,
		}); err != nil {
			t.Fatalf("Enqueue big %d: %v", i, err)
		}
	}
	if err := p.Enqueue(CaptureFrame{
		Packet: pipelineTestPacket(78, 2, 2, 8, 100), FlowKey: "small-owner-b",
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1,
		FIBGeneration: 1, QueueNumber: 78, QueueEpoch: 11,
	}); err != nil {
		t.Fatalf("Enqueue small: %v", err)
	}

	if got := p.Drain(32); got != 18 {
		t.Fatalf("Drain(32) = %d, want 18", got)
	}
	if got := framesAdmitted.Load(); got != 18 {
		t.Fatalf("framesAdmitted = %d, want 18 (owner-a 17 large + owner-b 1 small)", got)
	}
	if got := batchesReceived.Load(); got < 2 {
		t.Fatalf("batchesReceived = %d, want >= 2 (17 large + 1 small split into byte-capped chunks <= 1 MiB)", got)
	}
	if got := acceptedConns.Load(); got != 1 {
		t.Fatalf("acceptedConns = %d, want 1 (shared submit stream never aborted)", got)
	}

	// Direct oversized batch passed to SocketReinjectSubmitter.SubmitAdjudicated
	// must fail locally BEFORE touching/closing the live submit stream.
	oversized := make([]AdjudicatedFrame, 18)
	dl := pipelineTestMonotonicDeadline(t, time.Second)
	for i := range oversized {
		oversized[i] = AdjudicatedFrame{
			Frame:           CaptureFrame{Packet: largePayloadTestPacket20054(77, uint32(200+i), 62000), FlowKey: "direct-big"},
			Origin:          CaptureOrigin{Family: CaptureFamilyInet, Hook: CaptureHookForward, Owner: "owner-a", STN: "st0", OwnedIfindex: 7},
			Lease:           ReinjectLease{RequestID: uint64(200 + i), PermitEpoch: 1, QueueNumber: 77, QueueEpoch: 10},
			DeadlineMonoNS:  dl,
			DeadlineClockID: reinjectDeadlineClockMonotonic,
		}
	}
	if _, err := sub.SubmitAdjudicated(oversized); err == nil {
		t.Fatalf("expected cap error for direct 18x62KB batch, got nil")
	}
	// Follow-up valid frame must succeed on the SAME connection (acceptedConns still 1).
	if _, err := sub.SubmitAdjudicated(oversized[:1]); err != nil {
		t.Fatalf("follow-up valid submit failed after local cap rejection: %v", err)
	}
	if got := acceptedConns.Load(); got != 1 {
		t.Fatalf("local cap error closed submit stream: acceptedConns = %d, want 1", got)
	}
}
