package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/logging"
)

type sseRecorder19941 struct {
	mu      sync.Mutex
	hdr     http.Header
	body    bytes.Buffer
	flushed chan struct{}
	once    sync.Once
}

func newSSERecorder19941() *sseRecorder19941 {
	return &sseRecorder19941{
		hdr:     make(http.Header),
		flushed: make(chan struct{}),
	}
}

func (r *sseRecorder19941) Header() http.Header         { return r.hdr }
func (r *sseRecorder19941) WriteHeader(_ int)           {}
func (r *sseRecorder19941) Write(p []byte) (int, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.body.Write(p) }
func (r *sseRecorder19941) Flush()                      { r.once.Do(func() { close(r.flushed) }) }
func (r *sseRecorder19941) String() string              { r.mu.Lock(); defer r.mu.Unlock(); return r.body.String() }

func rawFilterLogFrameREST19941(ruleID, termID, policyID uint32) []byte {
	data := make([]byte, 160)
	binary.LittleEndian.PutUint64(data[0:8], 1_700_000_300_000_000_000)
	copy(data[8:12], net.ParseIP("10.0.1.10").To4())
	copy(data[24:28], net.ParseIP("10.0.2.20").To4())
	binary.BigEndian.PutUint16(data[40:42], 51234)
	binary.BigEndian.PutUint16(data[42:44], 443)
	binary.LittleEndian.PutUint32(data[44:48], policyID)
	binary.LittleEndian.PutUint16(data[48:50], 1)
	binary.LittleEndian.PutUint16(data[50:52], 2)
	data[52] = dataplane.EventTypeFilterLog
	data[53] = 6 // TCP
	data[54] = 2 // deny
	data[55] = 2 // AF_INET
	binary.LittleEndian.PutUint32(data[56:60], ruleID)
	binary.LittleEndian.PutUint32(data[60:64], termID)
	return data
}

func TestRESTEventsHistoryTruncated19940(t *testing.T) {
	wrapped := logging.NewEventBuffer(3)
	for i := 1; i <= 5; i++ {
		proto := "TCP"
		protoNum := uint8(6)
		if i <= 2 {
			proto = "ICMP"
			protoNum = 1
		}
		wrapped.Add(logging.EventRecord{Type: "SESSION_OPEN", Protocol: proto, ProtocolNum: protoNum, SrcAddr: "10.0.0.1:1"})
	}
	fresh := logging.NewEventBuffer(3)
	for i := 3; i <= 5; i++ {
		fresh.Add(logging.EventRecord{Type: "SESSION_OPEN", Protocol: "TCP", ProtocolNum: 6, SrcAddr: "10.0.0.1:1"})
	}

	sw := &Server{eventBuf: wrapped}
	sf := &Server{eventBuf: fresh}

	decode := func(t *testing.T, body []byte) EventsResponse {
		t.Helper()
		var out EventsResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("unmarshal EventsResponse: %v; body=%s", err, body)
		}
		return out
	}

	// Unfiltered wrapped vs fresh.
	rrW := httptest.NewRecorder()
	sw.eventsHandler(rrW, httptest.NewRequest("GET", "/api/v1/security/events", nil))
	rrF := httptest.NewRecorder()
	sf.eventsHandler(rrF, httptest.NewRequest("GET", "/api/v1/security/events", nil))

	respW := decode(t, rrW.Body.Bytes())
	respF := decode(t, rrF.Body.Bytes())
	if !respW.HistoryTruncated || respW.EvictedTotal != 2 || respW.OldestRetainedSeq != 3 || len(respW.Data) != 3 {
		t.Fatalf("wrapped REST response = %+v, want truncated=true evicted=2 oldest=3 len=3", respW)
	}
	if rrW.Header().Get("X-History-Truncated") != "true" || rrW.Header().Get("X-History-Evicted-Total") != "2" || rrW.Header().Get("X-History-Oldest-Seq") != "3" {
		t.Fatalf("wrapped headers = %v", rrW.Header())
	}
	if respF.HistoryTruncated || respF.EvictedTotal != 0 || respF.OldestRetainedSeq != 1 || len(respF.Data) != 3 {
		t.Fatalf("fresh REST response = %+v, want truncated=false evicted=0 oldest=1 len=3", respF)
	}
	if rrF.Header().Get("X-History-Truncated") != "" {
		t.Fatalf("fresh ring unexpectedly set X-History-Truncated=%q", rrF.Header().Get("X-History-Truncated"))
	}

	// Filtered matching + filtered zero-row on wrapped ring both expose truncation.
	rrWFilt := httptest.NewRecorder()
	sw.eventsHandler(rrWFilt, httptest.NewRequest("GET", "/api/v1/security/events?protocol=tcp", nil))
	respWFilt := decode(t, rrWFilt.Body.Bytes())
	if !respWFilt.HistoryTruncated || respWFilt.EvictedTotal != 2 || respWFilt.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped filtered REST response = %+v", respWFilt)
	}

	rrWZero := httptest.NewRecorder()
	sw.eventsHandler(rrWZero, httptest.NewRequest("GET", "/api/v1/security/events?protocol=icmp", nil))
	respWZero := decode(t, rrWZero.Body.Bytes())
	if len(respWZero.Data) != 0 || !respWZero.HistoryTruncated || respWZero.EvictedTotal != 2 || respWZero.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped zero-row filtered REST response = %+v", respWZero)
	}
}

func TestRESTAndSSEFilterRuleAndTermIdentity19941(t *testing.T) {
	recTerm0, ok := logging.DecodeRawEventRecord(rawFilterLogFrameREST19941(42, 0, 99))
	if !ok {
		t.Fatal("DecodeRawEventRecord rejected FILTER_LOG term=0 frame")
	}
	recTerm1, ok := logging.DecodeRawEventRecord(rawFilterLogFrameREST19941(42, 1, 99))
	if !ok {
		t.Fatal("DecodeRawEventRecord rejected FILTER_LOG term=1 frame")
	}

	eb := logging.NewEventBuffer(16)
	eb.Add(recTerm0)
	eb.Add(recTerm1)
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", PolicyID: 7, RuleID: 7, TermID: 0, SrcAddr: "10.0.1.10:1", DstAddr: "10.0.2.20:80"})
	s := &Server{eventBuf: eb}

	// 1. REST history projection.
	rr := httptest.NewRecorder()
	s.eventsHandler(rr, httptest.NewRequest("GET", "/api/v1/security/events", nil))
	if rr.Code != 200 {
		t.Fatalf("status = %d; body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if !strings.Contains(body, `"filter_rule_id":42,"filter_term_id":0`) {
		t.Fatalf("REST JSON dropped explicit zero term index:\n%s", body)
	}
	if !strings.Contains(body, `"filter_rule_id":42,"filter_term_id":1`) {
		t.Fatalf("REST JSON missing term=1 identity:\n%s", body)
	}
	evs := decodeEvents(t, rr.Body.Bytes())
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3", len(evs))
	}
	if evs[0].FilterRuleID != nil || evs[0].FilterTermID != nil || evs[0].PolicyID != 7 {
		t.Fatalf("non-filter REST event should omit filter IDs and keep PolicyID=7: %+v", evs[0])
	}
	if evs[1].FilterRuleID == nil || *evs[1].FilterRuleID != 42 || evs[1].FilterTermID == nil || *evs[1].FilterTermID != 1 || evs[1].PolicyID != 99 {
		t.Fatalf("REST FILTER_LOG term=1 = %+v", evs[1])
	}
	if evs[2].FilterRuleID == nil || *evs[2].FilterRuleID != 42 || evs[2].FilterTermID == nil || *evs[2].FilterTermID != 0 || evs[2].PolicyID != 99 {
		t.Fatalf("REST FILTER_LOG term=0 = %+v", evs[2])
	}

	// 2. Live SSE structured events stream projection.
	sseEB := logging.NewEventBuffer(16)
	sseSrv := &Server{eventBuf: sseEB}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/api/v1/events/stream?category=firewall", nil).WithContext(ctx)
	sseRec := newSSERecorder19941()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sseSrv.eventStreamHandler(sseRec, req)
	}()

	select {
	case <-sseRec.flushed:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
		t.Fatal("SSE handler did not flush headers")
	}
	sseEB.Add(recTerm0)
	sseEB.Add(recTerm1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(sseRec.String(), `"filter_term_id":1`) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	sseBody := sseRec.String()
	if !strings.Contains(sseBody, `"filter_rule_id":42,"filter_term_id":0`) {
		t.Fatalf("SSE stream dropped explicit term=0 identity:\n%s", sseBody)
	}
	if !strings.Contains(sseBody, `"filter_rule_id":42,"filter_term_id":1`) {
		t.Fatalf("SSE stream missing term=1 identity:\n%s", sseBody)
	}
}
