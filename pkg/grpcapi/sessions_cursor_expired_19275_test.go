package grpcapi

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/diagcmd"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// cursorExpiryDP19275 models a cursor-capable dataplane whose IterateSessionsFrom
// and IterateSessionsV6From enforce live-cursor existence, returning
// dataplane.ErrSessionCursorExpired whenever the cursor key is absent or a
// mid-walk expiry hook fires.
type cursorExpiryDP19275 struct {
	*dataplane.Manager

	v4Order []dataplane.SessionKey
	v4Vals  map[dataplane.SessionKey]dataplane.SessionValue
	v6Order []dataplane.SessionKeyV6
	v6Vals  map[dataplane.SessionKeyV6]dataplane.SessionValueV6

	countWalks    int
	failV4MidWalk bool
	failV6MidWalk bool
	expireOnCall  int
	v4FromCalls   int
	v6FromCalls   int
	alwaysExpire  bool
	fwdDeleteErr  error
}

func newCursorExpiryDP19275(nV4, nV6 int) *cursorExpiryDP19275 {
	d := &cursorExpiryDP19275{
		Manager: dataplane.New(),
		v4Vals:  make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6Vals:  make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}
	for i := 1; i <= nV4; i++ {
		var k dataplane.SessionKey
		binary.BigEndian.PutUint32(k.SrcIP[:], 0x0a000000|uint32(i))
		k.DstIP = [4]byte{10, 0, 2, 1}
		k.SrcPort = uint16(10000 + i)
		k.DstPort = 443
		k.Protocol = 6
		d.v4Order = append(d.v4Order, k)
		d.v4Vals[k] = dataplane.SessionValue{
			State:       dataplane.SessStateEstablished,
			SessionID:   uint64(i),
			IngressZone: 1,
			EgressZone:  2,
		}
	}
	for i := 1; i <= nV6; i++ {
		var k dataplane.SessionKeyV6
		k.SrcIP = [16]byte{0x20, 0x01, 0x0d, 0xb8}
		binary.BigEndian.PutUint32(k.SrcIP[12:], uint32(i))
		k.DstIP = [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		k.SrcPort = uint16(20000 + i)
		k.DstPort = 443
		k.Protocol = 6
		d.v6Order = append(d.v6Order, k)
		d.v6Vals[k] = dataplane.SessionValueV6{
			State:       dataplane.SessStateEstablished,
			SessionID:   uint64(1000 + i),
			IngressZone: 1,
			EgressZone:  2,
		}
	}
	return d
}

func (d *cursorExpiryDP19275) IsLoaded() bool { return true }

func (d *cursorExpiryDP19275) deleteV4Key(k dataplane.SessionKey) {
	delete(d.v4Vals, k)
	for i, existing := range d.v4Order {
		if existing == k {
			d.v4Order = append(d.v4Order[:i], d.v4Order[i+1:]...)
			break
		}
	}
}

func (d *cursorExpiryDP19275) deleteV6Key(k dataplane.SessionKeyV6) {
	delete(d.v6Vals, k)
	for i, existing := range d.v6Order {
		if existing == k {
			d.v6Order = append(d.v6Order[:i], d.v6Order[i+1:]...)
			break
		}
	}
}

func (d *cursorExpiryDP19275) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.countWalks++
	for _, k := range d.v4Order {
		if !fn(k, d.v4Vals[k]) {
			return nil
		}
	}
	return nil
}

func (d *cursorExpiryDP19275) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.countWalks++
	for _, k := range d.v6Order {
		if !fn(k, d.v6Vals[k]) {
			return nil
		}
	}
	return nil
}

func (d *cursorExpiryDP19275) IterateSessionsFrom(cursor *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.v4FromCalls++
	if d.alwaysExpire {
		return dataplane.ErrSessionCursorExpired
	}
	if d.expireOnCall > 0 && d.v4FromCalls == d.expireOnCall {
		return dataplane.ErrSessionCursorExpired
	}
	start := 0
	if cursor != nil {
		found := false
		for i, k := range d.v4Order {
			if k == *cursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return dataplane.ErrSessionCursorExpired
		}
	}
	for i, k := range d.v4Order[start:] {
		if d.failV4MidWalk && i == 1 {
			return dataplane.ErrSessionCursorExpired
		}
		if !fn(k, d.v4Vals[k]) {
			return nil
		}
	}
	return nil
}

func (d *cursorExpiryDP19275) IterateSessionsV6From(cursor *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.v6FromCalls++
	if d.alwaysExpire {
		return dataplane.ErrSessionCursorExpired
	}
	if d.expireOnCall > 0 && d.v6FromCalls == d.expireOnCall {
		return dataplane.ErrSessionCursorExpired
	}
	start := 0
	if cursor != nil {
		found := false
		for i, k := range d.v6Order {
			if k == *cursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return dataplane.ErrSessionCursorExpired
		}
	}
	for i, k := range d.v6Order[start:] {
		if d.failV6MidWalk && i == 1 {
			return dataplane.ErrSessionCursorExpired
		}
		if !fn(k, d.v6Vals[k]) {
			return nil
		}
	}
	return nil
}

func (d *cursorExpiryDP19275) DeleteSession(k dataplane.SessionKey) error {
	if d.fwdDeleteErr != nil {
		return d.fwdDeleteErr
	}
	if _, ok := d.v4Vals[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	d.deleteV4Key(k)
	return nil
}

func (d *cursorExpiryDP19275) DeleteSessionV6(k dataplane.SessionKeyV6) error {
	if d.fwdDeleteErr != nil {
		return d.fwdDeleteErr
	}
	if _, ok := d.v6Vals[k]; !ok {
		return ebpf.ErrKeyNotExist
	}
	d.deleteV6Key(k)
	return nil
}

func TestGetSessionsCursorExpiredReturnsFailedPrecondition19275(t *testing.T) {
	origLimiter := sessionWalkLimiter
	sessionWalkLimiter = diagcmd.NewLimiter(1)
	t.Cleanup(func() { sessionWalkLimiter = origLimiter })

	t.Run("expired v4 cursor returns FailedPrecondition without duplicating or total walk", func(t *testing.T) {
		dp := newCursorExpiryDP19275(4, 2)
		s := newViewServer(t, dp)

		p1, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{PageSize: 2, NoEnrich: true})
		if err != nil {
			t.Fatalf("page 1: %v", err)
		}
		if len(p1.Sessions) != 2 || p1.NextPageToken == "" {
			t.Fatalf("page 1: len=%d token=%q, want 2 and non-empty token", len(p1.Sessions), p1.NextPageToken)
		}

		// Expire the cursor key (2nd v4 session) between pages.
		dp.deleteV4Key(dp.v4Order[1])
		walksBefore := dp.countWalks

		p2, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
			PageSize:  2,
			PageToken: p1.NextPageToken,
			NoEnrich:  true,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expired v4 cursor: err=%v (code=%v), want FailedPrecondition", err, status.Code(err))
		}
		if p2 != nil {
			t.Fatalf("expired v4 cursor returned response %+v, want nil", p2)
		}
		if dp.countWalks != walksBefore {
			t.Fatalf("expired v4 cursor ran %d extra total count walks, want 0", dp.countWalks-walksBefore)
		}
		if got := sessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("sessionWalkLimiter leaked %d slot(s)", got)
		}
	})

	t.Run("expired v6 cursor returns FailedPrecondition without duplicating or total walk", func(t *testing.T) {
		dp := newCursorExpiryDP19275(0, 4)
		s := newViewServer(t, dp)

		p1, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{PageSize: 2, NoEnrich: true})
		if err != nil {
			t.Fatalf("page 1: %v", err)
		}
		if len(p1.Sessions) != 2 || p1.NextPageToken == "" {
			t.Fatalf("page 1: len=%d token=%q, want 2 and non-empty token", len(p1.Sessions), p1.NextPageToken)
		}

		dp.deleteV6Key(dp.v6Order[1])
		walksBefore := dp.countWalks

		p2, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
			PageSize:  2,
			PageToken: p1.NextPageToken,
			NoEnrich:  true,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expired v6 cursor: err=%v (code=%v), want FailedPrecondition", err, status.Code(err))
		}
		if p2 != nil {
			t.Fatalf("expired v6 cursor returned response %+v, want nil", p2)
		}
		if dp.countWalks != walksBefore {
			t.Fatalf("expired v6 cursor ran %d extra total count walks, want 0", dp.countWalks-walksBefore)
		}
		if got := sessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("sessionWalkLimiter leaked %d slot(s)", got)
		}
	})

	t.Run("mid-walk v4 and v6 anchor expiry returns FailedPrecondition", func(t *testing.T) {
		dp4 := newCursorExpiryDP19275(4, 0)
		dp4.failV4MidWalk = true
		s4 := newViewServer(t, dp4)
		if _, err := s4.GetSessions(context.Background(), &pb.GetSessionsRequest{PageSize: 3, NoEnrich: true}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("mid-walk v4 expiry: err=%v (code=%v), want FailedPrecondition", err, status.Code(err))
		}

		dp6 := newCursorExpiryDP19275(0, 4)
		dp6.failV6MidWalk = true
		s6 := newViewServer(t, dp6)
		if _, err := s6.GetSessions(context.Background(), &pb.GetSessionsRequest{PageSize: 3, NoEnrich: true}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("mid-walk v6 expiry: err=%v (code=%v), want FailedPrecondition", err, status.Code(err))
		}
	})

	t.Run("LegacyDataPlaneAdapter preserves ErrSessionCursorExpired to FailedPrecondition", func(t *testing.T) {
		dp := newCursorExpiryDP19275(3, 0)
		adapter := &loadedLegacyAdapter19275{
			LegacyDataPlaneAdapter: &dpuserspace.LegacyDataPlaneAdapter{DataPlane: dp},
		}
		s := newViewServer(t, adapter)

		p1, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{PageSize: 1, NoEnrich: true})
		if err != nil {
			t.Fatalf("adapter page 1: %v", err)
		}
		dp.deleteV4Key(dp.v4Order[0])

		_, err = s.GetSessions(context.Background(), &pb.GetSessionsRequest{
			PageSize:  1,
			PageToken: p1.NextPageToken,
			NoEnrich:  true,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("adapter expired cursor: err=%v (code=%v), want FailedPrecondition", err, status.Code(err))
		}
	})
}

type loadedLegacyAdapter19275 struct {
	*dpuserspace.LegacyDataPlaneAdapter
}

func (a *loadedLegacyAdapter19275) IsLoaded() bool { return true }

func TestGetSessionsCursorPaginationMatrix19275(t *testing.T) {
	cases := []struct {
		name     string
		nV4, nV6 int
		pageSize int32
	}{
		{"empty map", 0, 0, 2},
		{"v4 only exact boundary", 4, 0, 2},
		{"v6 only exact boundary", 0, 4, 2},
		{"v4+v6 transition", 3, 3, 2},
		{"single page covers all", 2, 1, 5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dp := newCursorExpiryDP19275(tc.nV4, tc.nV6)
			s := newViewServer(t, dp)

			seen := map[uint64]int{}
			token := ""
			for page := 0; page < 20; page++ {
				resp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
					PageSize:  tc.pageSize,
					PageToken: token,
					NoEnrich:  true,
				})
				if err != nil {
					t.Fatalf("page %d: %v", page, err)
				}
				if int32(len(resp.Sessions)) > tc.pageSize {
					t.Fatalf("page %d returned %d rows > pageSize %d", page, len(resp.Sessions), tc.pageSize)
				}
				for _, se := range resp.Sessions {
					seen[se.SessionId]++
				}
				if resp.NextPageToken == "" {
					break
				}
				token = resp.NextPageToken
				if page == 19 {
					t.Fatal("pagination did not terminate")
				}
			}
			want := tc.nV4 + tc.nV6
			if len(seen) != want {
				t.Fatalf("seen %d unique sessions, want %d", len(seen), want)
			}
			for id, count := range seen {
				if count != 1 {
					t.Fatalf("session %d seen %d times, want 1", id, count)
				}
			}
		})
	}
}

func TestClearFilteredSessionsRecoversFromCursorExpiry19275(t *testing.T) {
	origBatch := clearFilteredBatch
	clearFilteredBatch = 4
	t.Cleanup(func() { clearFilteredBatch = origBatch })

	t.Run("recovers cleanly when v4 and v6 anchors expire mid-clear", func(t *testing.T) {
		dp := newCursorExpiryDP19275(15, 15)
		dp.expireOnCall = 2 // 2nd chunk hits ErrSessionCursorExpired for both v4 and v6
		s := newBoundedClearServer(t, dp)

		resp, err := s.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Protocol: "tcp"})
		if err != nil {
			t.Fatalf("ClearSessions RPC error: %v", err)
		}
		if resp.Failures != 0 {
			t.Fatalf("Failures = %d (%q), want 0 after anchor-expiry recovery", resp.Failures, resp.FailureSummary)
		}
		if resp.Ipv4Cleared != 15 || resp.Ipv6Cleared != 15 {
			t.Fatalf("cleared = (%d, %d), want (15, 15)", resp.Ipv4Cleared, resp.Ipv6Cleared)
		}
		if len(dp.v4Vals) != 0 || len(dp.v6Vals) != 0 {
			t.Fatalf("remaining = (%d, %d), want (0, 0)", len(dp.v4Vals), len(dp.v6Vals))
		}
	})

	t.Run("terminates boundedly on persistent cursor expiry without progress", func(t *testing.T) {
		dp := newCursorExpiryDP19275(10, 10)
		dp.alwaysExpire = true
		s := newBoundedClearServer(t, dp)

		resp, err := s.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Protocol: "tcp"})
		if err != nil {
			t.Fatalf("ClearSessions RPC error: %v", err)
		}
		if resp.Failures == 0 {
			t.Fatal("expected persistent cursor expiry to surface in Failures")
		}
		if dp.v4FromCalls != maxClearCursorExpiredRetries || dp.v6FromCalls != maxClearCursorExpiredRetries {
			t.Fatalf("fromCalls = (%d, %d), want (%d, %d)", dp.v4FromCalls, dp.v6FromCalls, maxClearCursorExpiredRetries, maxClearCursorExpiredRetries)
		}
	})

	t.Run("terminates immediately when deletes fail and anchor expires", func(t *testing.T) {
		dp := newCursorExpiryDP19275(10, 0)
		dp.expireOnCall = 2
		dp.fwdDeleteErr = errors.New("EBUSY")
		s := newBoundedClearServer(t, dp)

		resp, err := s.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Protocol: "tcp"})
		if err != nil {
			t.Fatalf("ClearSessions RPC error: %v", err)
		}
		if resp.Failures == 0 {
			t.Fatal("expected Failures > 0 when forward deletes fail")
		}
		if dp.v4FromCalls != 2 {
			t.Fatalf("v4FromCalls = %d, want 2 (must stop on zero delete progress)", dp.v4FromCalls)
		}
		if got := fmt.Sprintf("%s", resp.FailureSummary); got == "" {
			t.Fatal("expected non-empty FailureSummary")
		}
	})
}
