package api

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type scriptedDrainStep20051 struct {
	resp *dpuserspace.CaptureControlResponse
	err  error
}

type scriptedDropObsDP20051 struct {
	*fakeObsDP
	mu    sync.Mutex
	steps []scriptedDrainStep20051
	idx   int
}

func (d *scriptedDropObsDP20051) CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.idx >= len(d.steps) {
		return &dpuserspace.CaptureControlResponse{SessionID: sessionID, Armed: false}, nil
	}
	step := d.steps[d.idx]
	d.idx++
	return step.resp, step.err
}

func parsePCAPNGISB20051(t *testing.T, raw []byte) (found bool, recv, drop, deliv uint64, comment string) {
	t.Helper()
	const (
		blockISB    uint32 = 0x00000005
		optEnd      uint16 = 0
		optComment  uint16 = 1
		optIsbRecv  uint16 = 4
		optIsbDrop  uint16 = 5
		optIsbDeliv uint16 = 8
	)
	for off := 0; off < len(raw); {
		if off+12 > len(raw) {
			t.Fatalf("truncated PCAPNG block at %d", off)
		}
		btype := binary.LittleEndian.Uint32(raw[off : off+4])
		blen := int(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
		if blen < 12 || blen%4 != 0 || off+blen > len(raw) {
			t.Fatalf("invalid PCAPNG block length %d at %d (total=%d)", blen, off, len(raw))
		}
		trailer := int(binary.LittleEndian.Uint32(raw[off+blen-4 : off+blen]))
		if trailer != blen {
			t.Fatalf("PCAPNG block trailer mismatch: %d != %d", trailer, blen)
		}
		if btype == blockISB {
			found = true
			body := raw[off+8 : off+blen-4]
			if len(body) < 12 {
				t.Fatalf("PCAPNG ISB body too short: %d", len(body))
			}
			for optOff := 12; optOff+4 <= len(body); {
				code := binary.LittleEndian.Uint16(body[optOff : optOff+2])
				olen := int(binary.LittleEndian.Uint16(body[optOff+2 : optOff+4]))
				optOff += 4
				if code == optEnd {
					break
				}
				val := body[optOff : optOff+olen]
				switch code {
				case optComment:
					comment = string(val)
				case optIsbRecv:
					recv = binary.LittleEndian.Uint64(val)
				case optIsbDrop:
					drop = binary.LittleEndian.Uint64(val)
				case optIsbDeliv:
					deliv = binary.LittleEndian.Uint64(val)
				}
				optOff += olen + (4-(olen%4))%4
			}
		}
		off += blen
	}
	return found, recv, drop, deliv, comment
}

// TestCaptureDisclosesRingDropsAndAbortedDrains_20051 verifies that REST
// PCAPNG captures emit a standard Interface Statistics Block (isb_ifdrop +
// abort comment) and that both PCAPNG and classic PCAP disclose ring drops and
// mid-stream drain errors via HTTP trailers (#20051).
func TestCaptureDisclosesRingDropsAndAbortedDrains_20051(t *testing.T) {
	store := authzStore(t, `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
}
`)
	pkt := dpuserspace.CapturePacketWire{
		TsSec:     1700000000,
		TsNsec:    500,
		Ifindex:   5,
		Interface: "ge-0/0/0",
		QueueID:   0,
		Direction: "rx",
		LinkType:  dpuserspace.LinkTypeEthernet,
		OrigLen:   64,
		DataHex:   hex.EncodeToString(bytes.Repeat([]byte{0x33}, 64)),
	}

	t.Run("pcapng_lossy_completion", func(t *testing.T) {
		dp := &scriptedDropObsDP20051{
			fakeObsDP: &fakeObsDP{Manager: dataplane.New()},
			steps: []scriptedDrainStep20051{{
				resp: &dpuserspace.CaptureControlResponse{
					SessionID:     77,
					Armed:         false,
					CapturedTotal: 1,
					DroppedTotal:  5000,
					Packets:       []dpuserspace.CapturePacketWire{pkt},
				},
			}},
		}
		s := &Server{dp: dp, store: store}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=10&timeout=5&format=pcapng", nil)
		rec := httptest.NewRecorder()
		s.captureHandler(rec, req)

		res := rec.Result()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", res.StatusCode)
		}
		found, recv, drop, deliv, comment := parsePCAPNGISB20051(t, rec.Body.Bytes())
		if !found {
			t.Fatal("PCAPNG output missing Interface Statistics Block")
		}
		if recv != 5001 || drop != 5000 || deliv != 1 {
			t.Fatalf("ISB = (recv=%d, drop=%d, deliv=%d), want (5001, 5000, 1)", recv, drop, deliv)
		}
		if comment != "" {
			t.Fatalf("ISB comment = %q, want empty on normal completion", comment)
		}
		if got := res.Trailer.Get(captureTrailerDropped); got != "5000" {
			t.Fatalf("trailer %s = %q, want 5000", captureTrailerDropped, got)
		}
		if got := res.Trailer.Get(captureTrailerCaptured); got != "1" {
			t.Fatalf("trailer %s = %q, want 1", captureTrailerCaptured, got)
		}
		if got := res.Trailer.Get(captureTrailerStatus); got != "complete" {
			t.Fatalf("trailer %s = %q, want complete", captureTrailerStatus, got)
		}
		if got := res.Trailer.Get(captureTrailerError); got != "" {
			t.Fatalf("trailer %s = %q, want empty", captureTrailerError, got)
		}
	})

	t.Run("pcapng_aborted_midstream_drain", func(t *testing.T) {
		dp := &scriptedDropObsDP20051{
			fakeObsDP: &fakeObsDP{Manager: dataplane.New()},
			steps: []scriptedDrainStep20051{
				{
					resp: &dpuserspace.CaptureControlResponse{
						SessionID:     77,
						Armed:         true,
						CapturedTotal: 1,
						DroppedTotal:  42,
						Packets:       []dpuserspace.CapturePacketWire{pkt},
					},
				},
				{
					err: errors.New("helper socket reset\nmid-capture"),
				},
			},
		}
		s := &Server{dp: dp, store: store}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=10&timeout=5&format=pcapng", nil)
		rec := httptest.NewRecorder()
		s.captureHandler(rec, req)

		res := rec.Result()
		found, recv, drop, deliv, comment := parsePCAPNGISB20051(t, rec.Body.Bytes())
		if !found {
			t.Fatal("aborted PCAPNG output missing Interface Statistics Block")
		}
		if recv != 43 || drop != 42 || deliv != 1 {
			t.Fatalf("ISB = (recv=%d, drop=%d, deliv=%d), want (43, 42, 1)", recv, drop, deliv)
		}
		if comment != "capture aborted: helper socket reset mid-capture" {
			t.Fatalf("ISB comment = %q, want %q", comment, "capture aborted: helper socket reset mid-capture")
		}
		if got := res.Trailer.Get(captureTrailerStatus); got != "aborted" {
			t.Fatalf("trailer %s = %q, want aborted", captureTrailerStatus, got)
		}
		if got := res.Trailer.Get(captureTrailerError); got != "helper socket reset mid-capture" {
			t.Fatalf("trailer %s = %q, want %q", captureTrailerError, got, "helper socket reset mid-capture")
		}
		if got := res.Trailer.Get(captureTrailerDropped); got != "42" {
			t.Fatalf("trailer %s = %q, want 42", captureTrailerDropped, got)
		}
	})

	t.Run("classic_pcap_trailers_disclose_drops_and_abort", func(t *testing.T) {
		dp := &scriptedDropObsDP20051{
			fakeObsDP: &fakeObsDP{Manager: dataplane.New()},
			steps: []scriptedDrainStep20051{
				{
					resp: &dpuserspace.CaptureControlResponse{
						SessionID:     77,
						Armed:         true,
						CapturedTotal: 1,
						DroppedTotal:  5000,
						Packets:       []dpuserspace.CapturePacketWire{pkt},
					},
				},
				{
					err: errors.New("drain RPC failed"),
				},
			},
		}
		s := &Server{dp: dp, store: store}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=10&timeout=5&format=pcap", nil)
		rec := httptest.NewRecorder()
		s.captureHandler(rec, req)

		res := rec.Result()
		raw := rec.Body.Bytes()
		if len(raw) != 24+16+64 {
			t.Fatalf("classic pcap byte length = %d, want %d (valid header + 1 packet)", len(raw), 24+16+64)
		}
		if got := res.Trailer.Get(captureTrailerDropped); got != "5000" {
			t.Fatalf("trailer %s = %q, want 5000", captureTrailerDropped, got)
		}
		if got := res.Trailer.Get(captureTrailerStatus); got != "aborted" {
			t.Fatalf("trailer %s = %q, want aborted", captureTrailerStatus, got)
		}
		if got := res.Trailer.Get(captureTrailerError); got != "drain RPC failed" {
			t.Fatalf("trailer %s = %q, want %q", captureTrailerError, got, "drain RPC failed")
		}
	})
}
