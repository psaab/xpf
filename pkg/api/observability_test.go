package api

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type fakeObsDP struct {
	*dataplane.Manager
	mu           sync.Mutex
	captureStops []uint64
	drainSessIDs []uint64
	drainCalls   int
	startErr     error
	traceErr     error
	profileErr   error
	traceResp    *dpuserspace.TraceControlResponse
	profileResp  *dpuserspace.ProfileControlResponse
}

func (f *fakeObsDP) CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error) {
	if f.startErr != nil {
		return nil, f.startErr
	}
	return &dpuserspace.CaptureControlResponse{
		SessionID:  77,
		Armed:      true,
		MaxPackets: req.MaxPackets,
		Snaplen:    req.Snaplen,
	}, nil
}

func (f *fakeObsDP) CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drainCalls++
	f.drainSessIDs = append(f.drainSessIDs, sessionID)
	if f.drainCalls == 1 {
		return &dpuserspace.CaptureControlResponse{
			SessionID:     sessionID,
			Armed:         false,
			CapturedTotal: 1,
			Packets: []dpuserspace.CapturePacketWire{{
				TsSec:     1700000000,
				TsNsec:    123456789,
				Ifindex:   5,
				Interface: "ge-0/0/0",
				QueueID:   0,
				Direction: "rx",
				LinkType:  dpuserspace.LinkTypeEthernet,
				OrigLen:   64,
				DataHex:   hex.EncodeToString(bytes.Repeat([]byte{0x42}, 64)),
			}},
		}, nil
	}
	return &dpuserspace.CaptureControlResponse{SessionID: sessionID, Armed: false}, nil
}

func (f *fakeObsDP) CaptureStop(sessionID uint64) (*dpuserspace.CaptureControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.captureStops = append(f.captureStops, sessionID)
	return &dpuserspace.CaptureControlResponse{SessionID: sessionID, Armed: false}, nil
}

func (f *fakeObsDP) TraceControl(action string, req dpuserspace.TraceControlRequest) (*dpuserspace.TraceControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.traceErr != nil {
		return nil, f.traceErr
	}
	if f.traceResp != nil {
		return f.traceResp, nil
	}
	return &dpuserspace.TraceControlResponse{
		SessionID:       12,
		Armed:           action == "start",
		MaxPackets:      req.MaxPackets,
		CapturedPackets: 1,
		Records: []dpuserspace.TraceRecordWire{{
			Seq:        1,
			SrcIP:      "10.0.1.1",
			DstIP:      "198.51.100.1",
			Protocol:   6,
			Verdict:    "forward",
			PolicyID:   4,
			NATKind:    "snat",
			NATSrcIP:   "203.0.113.1",
			NATApplied: true,
		}},
	}, nil
}

func (f *fakeObsDP) ProfileControl(action string, req dpuserspace.ProfileControlRequest) (*dpuserspace.ProfileControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.profileErr != nil {
		return nil, f.profileErr
	}
	if f.profileResp != nil {
		return f.profileResp, nil
	}
	return &dpuserspace.ProfileControlResponse{
		Armed:       action == "start",
		Stride:      16,
		ClockSource: "tsc",
		Unit:        "tsc-cycles",
		TSCGHz:      2.5,
		Stages: []dpuserspace.ProfileStageWire{{
			Stage:        "parse",
			CyclesPerPkt: 12.5,
			NsPerPkt:     5.0,
			CPUSharePct:  50.0,
			Packets:      100,
			Calls:        10,
		}},
	}, nil
}

func TestCaptureHandlerStreamsValidPCAPNGAndDisarmsOnExit(t *testing.T) {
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
	dp := &fakeObsDP{Manager: dataplane.New()}
	s := &Server{dp: dp, store: store}

	r := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=1&timeout=5", nil)
	w := httptest.NewRecorder()
	s.captureHandler(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/x-pcapng" {
		t.Fatalf("Content-Type = %q, want application/x-pcapng", ct)
	}
	raw := w.Body.Bytes()
	if len(raw) < 28 {
		t.Fatalf("PCAPNG output too short: %d bytes", len(raw))
	}
	if got := binary.LittleEndian.Uint32(raw[0:4]); got != 0x0a0d0d0a {
		t.Fatalf("first block type = %#x, want SHB 0x0a0d0d0a", got)
	}
	if !bytes.Contains(raw, []byte("iface=ge-0/0/0 dir=rx queue=0")) {
		t.Fatalf("expected EPB comment in streamed PCAPNG")
	}
	if len(dp.drainSessIDs) == 0 || dp.drainSessIDs[0] != 77 {
		t.Fatalf("drainSessIDs = %v, want session 77 passed to CaptureDrain", dp.drainSessIDs)
	}
	if len(dp.captureStops) != 1 || dp.captureStops[0] != 77 {
		t.Fatalf("captureStops = %v, want [77] (auto-disarm on exit)", dp.captureStops)
	}
}

func TestCaptureHandlerValidationAndConflict(t *testing.T) {
	dp := &fakeObsDP{Manager: dataplane.New()}
	s := &Server{dp: dp}

	// Out-of-range snaplen -> 400.
	r := httptest.NewRequest(http.MethodPost, "/api/v1/capture?snaplen=10", nil)
	w := httptest.NewRecorder()
	s.captureHandler(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("snaplen=10 status = %d, want 400", w.Code)
	}

	// Mixed link types (direction=all) with format=pcap -> 400.
	r = httptest.NewRequest(http.MethodPost, "/api/v1/capture?direction=all&format=pcap", nil)
	w = httptest.NewRecorder()
	s.captureHandler(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("direction=all&format=pcap status = %d, want 400", w.Code)
	}

	// Unconfigured interface must fail closed even when store is nil.
	r = httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx", nil)
	w = httptest.NewRecorder()
	s.captureHandler(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unconfigured interface with nil store status = %d, want 400", w.Code)
	}

	// Missing interface must be refused with 400 (CLI parity, #20138).
	r = httptest.NewRequest(http.MethodPost, "/api/v1/capture?direction=rx", nil)
	w = httptest.NewRecorder()
	s.captureHandler(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing interface status = %d, want 400", w.Code)
	}

	// Concurrent active capture -> 409 Conflict.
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
	sWithStore := &Server{dp: dp, store: store}
	dp.startErr = errors.New("capture session already active; stop it first")
	r = httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx", nil)
	w = httptest.NewRecorder()
	sWithStore.captureHandler(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("already active capture status = %d, want 409", w.Code)
	}
}

func TestCaptureFormsAndBodyIndependentRoutes19586(t *testing.T) {
	for _, route := range []string{
		"POST /api/v1/capture",
		"POST /api/v1/trace",
		"POST /api/v1/dataplane/profile",
	} {
		if !restBodyIndependentCommandRoutes[route] {
			t.Fatalf("%s missing from restBodyIndependentCommandRoutes", route)
		}
	}

	// Query snaplen must not be shadowed by zero body.Snaplen, and chunked/HTTP2
	// empty body (ContentLength == -1, len == 0) must not fail closed.
	r := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&snaplen=512", io.NopCloser(bytes.NewReader(nil)))
	r.ContentLength = -1
	forms, ok := captureFormsFromRequest(r, "monitor traffic")
	if !ok || len(forms) == 0 {
		t.Fatalf("captureFormsFromRequest(chunked empty body) = (%v, %v), want ok", forms, ok)
	}
	foundSnap := false
	for _, f := range forms {
		if strings.Contains(f, "snaplen 512") {
			foundSnap = true
			break
		}
	}
	if !foundSnap {
		t.Fatalf("expected 'snaplen 512' in capture forms, got %v", forms)
	}
}

func TestTraceAndProfileRESTHandlers(t *testing.T) {
	dp := &fakeObsDP{Manager: dataplane.New()}
	s := &Server{dp: dp}

	// Out-of-bounds scalar checks -> 400.
	r := httptest.NewRequest(http.MethodPost, "/api/v1/trace", strings.NewReader(`{"action":"start","max_packets":5000}`))
	w := httptest.NewRecorder()
	s.tracePostHandler(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized max_packets status = %d, want 400", w.Code)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/v1/dataplane/profile", strings.NewReader(`{"action":"start","stride":9999}`))
	w = httptest.NewRecorder()
	s.profilePostHandler(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized stride status = %d, want 400", w.Code)
	}

	// POST /api/v1/trace
	r = httptest.NewRequest(http.MethodPost, "/api/v1/trace", strings.NewReader(`{"action":"start","protocol":"tcp","max_packets":32}`))
	w = httptest.NewRecorder()
	s.tracePostHandler(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/trace status = %d, body = %s", w.Code, w.Body.String())
	}

	// GET /api/v1/trace
	r = httptest.NewRequest(http.MethodGet, "/api/v1/trace", nil)
	w = httptest.NewRecorder()
	s.traceGetHandler(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/trace status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp struct {
		Success bool                             `json:"success"`
		Data    dpuserspace.TraceControlResponse `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode trace response: %v", err)
	}
	if !resp.Success || len(resp.Data.Records) != 1 || resp.Data.Records[0].NATSrcIP != "203.0.113.1" {
		t.Fatalf("unexpected trace response: %+v", resp)
	}

	// POST /api/v1/dataplane/profile
	r = httptest.NewRequest(http.MethodPost, "/api/v1/dataplane/profile", strings.NewReader(`{"action":"start","stride":16,"timeout_secs":30,"reset":true}`))
	w = httptest.NewRecorder()
	s.profilePostHandler(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/dataplane/profile status = %d, body = %s", w.Code, w.Body.String())
	}

	// GET /api/v1/dataplane/profile
	r = httptest.NewRequest(http.MethodGet, "/api/v1/dataplane/profile", nil)
	w = httptest.NewRecorder()
	s.profileGetHandler(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/dataplane/profile status = %d, body = %s", w.Code, w.Body.String())
	}
}

type backlogObsDP struct {
	*fakeObsDP
	drains []*dpuserspace.CaptureControlResponse
}

func (b *backlogObsDP) CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.drainCalls++
	b.drainSessIDs = append(b.drainSessIDs, sessionID)
	if b.drainCalls > len(b.drains) {
		return nil, errors.New("session already released")
	}
	return b.drains[b.drainCalls-1], nil
}

func TestCaptureHandlerDrainsMultiBatchTimeoutBacklogWithoutExtraPoll19680(t *testing.T) {
	pkt := dpuserspace.CapturePacketWire{
		TsSec:     1700000000,
		TsNsec:    100,
		Ifindex:   5,
		Interface: "ge-0/0/0",
		QueueID:   0,
		Direction: "rx",
		LinkType:  dpuserspace.LinkTypeEthernet,
		OrigLen:   64,
		DataHex:   hex.EncodeToString(bytes.Repeat([]byte{0x55}, 64)),
	}
	base := &fakeObsDP{Manager: dataplane.New()}
	dp := &backlogObsDP{
		fakeObsDP: base,
		drains: []*dpuserspace.CaptureControlResponse{
			{SessionID: 77, Armed: false, CapturedTotal: 2, PendingPackets: 1, Packets: []dpuserspace.CapturePacketWire{pkt}},
			{SessionID: 77, Armed: false, CapturedTotal: 2, PendingPackets: 0, Packets: []dpuserspace.CapturePacketWire{pkt}},
		},
	}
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
	s := &Server{dp: dp, store: store}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=10&timeout=5", nil)
	w := httptest.NewRecorder()
	s.captureHandler(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	if dp.drainCalls != 2 {
		t.Fatalf("drainCalls = %d, want 2 (must drain backlog then stop cleanly when PendingPackets==0)", dp.drainCalls)
	}

	// Empty disarm-race batch with PendingPackets > 0 must NOT short-circuit before trailing packet is drained.
	dpRace := &backlogObsDP{
		fakeObsDP: &fakeObsDP{Manager: dataplane.New()},
		drains: []*dpuserspace.CaptureControlResponse{
			{SessionID: 77, Armed: false, CapturedTotal: 1, PendingPackets: 1, Packets: nil},
			{SessionID: 77, Armed: false, CapturedTotal: 1, PendingPackets: 0, Packets: []dpuserspace.CapturePacketWire{pkt}},
		},
	}
	sRace := &Server{dp: dpRace, store: store}
	rRace := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=10&timeout=5", nil)
	wRace := httptest.NewRecorder()
	sRace.captureHandler(wRace, rRace)
	if wRace.Code != http.StatusOK {
		t.Fatalf("race status = %d, want 200", wRace.Code)
	}
	if dpRace.drainCalls != 2 {
		t.Fatalf("race drainCalls = %d, want 2 (must not drop trailing packet when Packets is empty but PendingPackets>0)", dpRace.drainCalls)
	}
}

func TestCaptureStartProtocolErrorNoFollowUp_19863(t *testing.T) {
	dp := &fakeObsDP{
		Manager: dataplane.New(),
		startErr: &dpuserspace.ObservabilityProtocolError{
			Verb:   "observability_capture",
			Action: "start",
			Reason: "helper returned capture start response with zero session_id",
		},
	}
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
	s := &Server{dp: dp, store: store}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=1&timeout=5", nil)
	w := httptest.NewRecorder()
	s.captureHandler(w, r)

	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (body=%s)", w.Code, w.Body.String())
	}
	if dp.drainCalls != 0 {
		t.Fatalf("drainCalls = %d, want 0 after CaptureStart protocol error", dp.drainCalls)
	}
	if len(dp.captureStops) != 0 {
		t.Fatalf("captureStops = %v, want empty after CaptureStart protocol error", dp.captureStops)
	}
}

func TestObservabilityHandlersMapProtocolErrorTo502_19863(t *testing.T) {
	traceProtoErr := &dpuserspace.ObservabilityProtocolError{
		Verb:   "observability_trace",
		Action: "status",
		Reason: "helper returned OK without trace response payload",
	}
	profileProtoErr := &dpuserspace.ObservabilityProtocolError{
		Verb:   "observability_profile",
		Action: "status",
		Reason: "helper returned OK without profile response payload",
	}
	dp := &fakeObsDP{
		Manager:    dataplane.New(),
		traceErr:   traceProtoErr,
		profileErr: profileProtoErr,
	}
	s := &Server{dp: dp}

	cases := []struct {
		name    string
		method  string
		path    string
		body    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{
			name:    "POST trace returns 502",
			method:  http.MethodPost,
			path:    "/api/v1/trace",
			body:    `{"action":"start"}`,
			handler: s.tracePostHandler,
		},
		{
			name:    "GET trace returns 502",
			method:  http.MethodGet,
			path:    "/api/v1/trace",
			handler: s.traceGetHandler,
		},
		{
			name:    "POST profile returns 502",
			method:  http.MethodPost,
			path:    "/api/v1/dataplane/profile",
			body:    `{"action":"start"}`,
			handler: s.profilePostHandler,
		},
		{
			name:    "GET profile returns 502",
			method:  http.MethodGet,
			path:    "/api/v1/dataplane/profile",
			handler: s.profileGetHandler,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			r := httptest.NewRequest(tc.method, tc.path, bodyReader)
			w := httptest.NewRecorder()
			tc.handler(w, r)
			if w.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502 (body=%s)", w.Code, w.Body.String())
			}
		})
	}
}
