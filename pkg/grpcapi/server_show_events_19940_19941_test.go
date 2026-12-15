package grpcapi

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
)

func rawFilterLogFrame19941(ruleID, termID, policyID uint32) []byte {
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

func TestGetEventsHistoryTruncated19940(t *testing.T) {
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

	// Unfiltered comparison.
	rw, err := sw.GetEvents(context.Background(), &pb.GetEventsRequest{Limit: 10})
	if err != nil {
		t.Fatalf("wrapped GetEvents: %v", err)
	}
	rf, err := sf.GetEvents(context.Background(), &pb.GetEventsRequest{Limit: 10})
	if err != nil {
		t.Fatalf("fresh GetEvents: %v", err)
	}
	if len(rw.Events) != 3 || len(rf.Events) != 3 {
		t.Fatalf("event counts wrapped=%d fresh=%d, want 3/3", len(rw.Events), len(rf.Events))
	}
	if !rw.HistoryTruncated || rw.EvictedTotal != 2 || rw.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped retention = (truncated=%v evicted=%d oldest=%d), want (true, 2, 3)",
			rw.HistoryTruncated, rw.EvictedTotal, rw.OldestRetainedSeq)
	}
	if rf.HistoryTruncated || rf.EvictedTotal != 0 || rf.OldestRetainedSeq != 1 {
		t.Fatalf("fresh retention = (truncated=%v evicted=%d oldest=%d), want (false, 0, 1)",
			rf.HistoryTruncated, rf.EvictedTotal, rf.OldestRetainedSeq)
	}

	// Filtered comparison (matching rows and zero matching rows).
	rwFilt, err := sw.GetEvents(context.Background(), &pb.GetEventsRequest{Limit: 10, Protocol: "tcp"})
	if err != nil {
		t.Fatalf("wrapped filtered GetEvents: %v", err)
	}
	if !rwFilt.HistoryTruncated || rwFilt.EvictedTotal != 2 || rwFilt.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped filtered retention = (truncated=%v evicted=%d oldest=%d)",
			rwFilt.HistoryTruncated, rwFilt.EvictedTotal, rwFilt.OldestRetainedSeq)
	}
	rwZero, err := sw.GetEvents(context.Background(), &pb.GetEventsRequest{Limit: 10, Protocol: "icmp"})
	if err != nil {
		t.Fatalf("wrapped zero-row filtered GetEvents: %v", err)
	}
	if len(rwZero.Events) != 0 || !rwZero.HistoryTruncated || rwZero.EvictedTotal != 2 || rwZero.OldestRetainedSeq != 3 {
		t.Fatalf("wrapped zero-row retention = (len=%d truncated=%v evicted=%d oldest=%d)",
			len(rwZero.Events), rwZero.HistoryTruncated, rwZero.EvictedTotal, rwZero.OldestRetainedSeq)
	}
}

func TestGetEventsFilterRuleAndTermIdentity19941(t *testing.T) {
	recTerm0, ok := logging.DecodeRawEventRecord(rawFilterLogFrame19941(42, 0, 99))
	if !ok {
		t.Fatal("DecodeRawEventRecord rejected FILTER_LOG term=0 frame")
	}
	recTerm1, ok := logging.DecodeRawEventRecord(rawFilterLogFrame19941(42, 1, 99))
	if !ok {
		t.Fatal("DecodeRawEventRecord rejected FILTER_LOG term=1 frame")
	}

	eb := logging.NewEventBuffer(16)
	eb.Add(recTerm0)
	eb.Add(recTerm1)
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", PolicyID: 7, RuleID: 7, TermID: 0, SrcAddr: "10.0.1.10:1", DstAddr: "10.0.2.20:80"})

	s := &Server{eventBuf: eb}
	resp, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Limit: 10})
	if err != nil {
		t.Fatalf("GetEvents: %v", err)
	}
	if len(resp.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(resp.Events))
	}
	// Newest first: POLICY_DENY, FILTER_LOG(term=1), FILTER_LOG(term=0).
	nonFilter := resp.Events[0]
	if nonFilter.FilterRuleId != nil || nonFilter.FilterTermId != nil || nonFilter.PolicyId != 7 {
		t.Fatalf("non-filter event should omit filter IDs and keep policy_id=7: %+v", nonFilter)
	}
	eTerm1 := resp.Events[1]
	eTerm0 := resp.Events[2]
	if eTerm1.FilterRuleId == nil || *eTerm1.FilterRuleId != 42 || eTerm1.FilterTermId == nil || *eTerm1.FilterTermId != 1 || eTerm1.PolicyId != 99 {
		t.Fatalf("FILTER_LOG term=1 = %+v, want rule=42 term=1 policy=99", eTerm1)
	}
	if eTerm0.FilterRuleId == nil || *eTerm0.FilterRuleId != 42 || eTerm0.FilterTermId == nil || *eTerm0.FilterTermId != 0 || eTerm0.PolicyId != 99 {
		t.Fatalf("FILTER_LOG term=0 = %+v, want explicit rule=42 term=0 policy=99", eTerm0)
	}
}
