package grpcapi

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type censusCountingCursorDP19949 struct {
	*cursorExpiryDP19275
	v4CountWalks int
	v6CountWalks int
	countErr     error
}

func (d *censusCountingCursorDP19949) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.v4CountWalks++
	if d.countErr != nil {
		return d.countErr
	}
	return d.cursorExpiryDP19275.IterateSessions(fn)
}

func (d *censusCountingCursorDP19949) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.v6CountWalks++
	if d.countErr != nil {
		return d.countErr
	}
	return d.cursorExpiryDP19275.IterateSessionsV6(fn)
}

func collectCursorPages19949(t *testing.T, s *Server, pageSize int32, skipContinuationTotals bool) (ids []uint64, pages []*pb.GetSessionsResponse) {
	t.Helper()
	token := ""
	for pageNum := 0; pageNum < 10; pageNum++ {
		req := &pb.GetSessionsRequest{
			PageSize:  pageSize,
			PageToken: token,
			NoEnrich:  true,
			SkipTotal: skipContinuationTotals && pageNum > 0,
		}
		resp, err := s.GetSessions(context.Background(), req)
		if err != nil {
			t.Fatalf("page %d GetSessions failed: %v", pageNum, err)
		}
		pages = append(pages, resp)
		for _, se := range resp.GetSessions() {
			ids = append(ids, se.GetSessionId())
		}
		token = resp.GetNextPageToken()
		if token == "" {
			break
		}
	}
	return ids, pages
}

func TestGetSessionsCursorSkipTotalOptOut_19949(t *testing.T) {
	t.Run("default path runs census on every page while skip_total on continuations runs only one initial census with identical rows", func(t *testing.T) {
		dpDefault := &censusCountingCursorDP19949{cursorExpiryDP19275: newCursorExpiryDP19275(4, 2)}
		sDefault := newViewServer(t, dpDefault)
		defaultIDs, defaultPages := collectCursorPages19949(t, sDefault, 2, false)
		if len(defaultPages) != 4 {
			// 4 v4 (2+2) + 2 v6 (2) + terminal empty page after full v6 page -> 4 pages, or 3 if exact boundary.
			// Verify we have at least 3 pages and all 6 unique rows.
			if len(defaultPages) < 3 {
				t.Fatalf("expected >= 3 pages, got %d", len(defaultPages))
			}
		}
		if len(defaultIDs) != 6 {
			t.Fatalf("default traversal got %d rows, want 6", len(defaultIDs))
		}
		for i, p := range defaultPages {
			if p.GetTotalOmitted() {
				t.Fatalf("default page %d unexpectedly set TotalOmitted=true", i)
			}
			if p.GetTotal() != 6 {
				t.Fatalf("default page %d Total = %d, want 6", i, p.GetTotal())
			}
		}
		if dpDefault.v4CountWalks != len(defaultPages) || dpDefault.v6CountWalks != len(defaultPages) {
			t.Fatalf("default count walks = (v4=%d, v6=%d), want (%d, %d)",
				dpDefault.v4CountWalks, dpDefault.v6CountWalks, len(defaultPages), len(defaultPages))
		}

		// Now opt out on continuation pages (page > 0): exact same row sequence,
		// TotalOmitted=true on continuation pages, and ONLY 1 full-table census!
		dpOptOut := &censusCountingCursorDP19949{cursorExpiryDP19275: newCursorExpiryDP19275(4, 2)}
		sOptOut := newViewServer(t, dpOptOut)
		optOutIDs, optOutPages := collectCursorPages19949(t, sOptOut, 2, true)
		if !reflect.DeepEqual(optOutIDs, defaultIDs) {
			t.Fatalf("row sequence diverged: opt-out %v != default %v", optOutIDs, defaultIDs)
		}
		if len(optOutPages) != len(defaultPages) {
			t.Fatalf("page count diverged: opt-out %d != default %d", len(optOutPages), len(defaultPages))
		}
		if optOutPages[0].GetTotalOmitted() || optOutPages[0].GetTotal() != 6 {
			t.Fatalf("page 0 (Total=%d, TotalOmitted=%v), want (6, false)",
				optOutPages[0].GetTotal(), optOutPages[0].GetTotalOmitted())
		}
		for i := 1; i < len(optOutPages); i++ {
			if !optOutPages[i].GetTotalOmitted() {
				t.Fatalf("continuation page %d TotalOmitted = false, want true", i)
			}
			if optOutPages[i].GetTotal() != 0 {
				t.Fatalf("continuation page %d Total = %d, want 0 when omitted", i, optOutPages[i].GetTotal())
			}
		}
		if dpOptOut.v4CountWalks != 1 || dpOptOut.v6CountWalks != 1 {
			t.Fatalf("opt-out count walks = (v4=%d, v6=%d), want exactly (1, 1)",
				dpOptOut.v4CountWalks, dpOptOut.v6CountWalks)
		}
	})

	t.Run("count error still fails when totals requested and expired token handling is unchanged", func(t *testing.T) {
		dp := &censusCountingCursorDP19949{
			cursorExpiryDP19275: newCursorExpiryDP19275(3, 0),
			countErr:            errors.New("count scan failed"),
		}
		s := newViewServer(t, dp)

		// Default (SkipTotal=false): census error surfaces as codes.Internal.
		_, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{PageSize: 2, NoEnrich: true})
		if status.Code(err) != codes.Internal {
			t.Fatalf("default census error code = %v (%v), want Internal", status.Code(err), err)
		}

		// With SkipTotal=true: census skipped, page succeeds with TotalOmitted=true.
		resp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
			PageSize:  2,
			NoEnrich:  true,
			SkipTotal: true,
		})
		if err != nil {
			t.Fatalf("SkipTotal=true unexpected err: %v", err)
		}
		if !resp.GetTotalOmitted() || resp.GetTotal() != 0 || len(resp.GetSessions()) != 2 {
			t.Fatalf("unexpected SkipTotal response: total=%d omitted=%v len=%d",
				resp.GetTotal(), resp.GetTotalOmitted(), len(resp.GetSessions()))
		}

		// Expired cursor token still returns codes.FailedPrecondition even with SkipTotal=true.
		dp.alwaysExpire = true
		_, err = s.GetSessions(context.Background(), &pb.GetSessionsRequest{
			PageSize:  2,
			PageToken: resp.GetNextPageToken(),
			NoEnrich:  true,
			SkipTotal: true,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expired token with SkipTotal=true code = %v (%v), want FailedPrecondition", status.Code(err), err)
		}
	})

	t.Run("peer request builder forwards skip_total without forwarding include_peer or page_token", func(t *testing.T) {
		in := &pb.GetSessionsRequest{
			IncludePeer: true,
			PageSize:    50,
			PageToken:   "v4:deadbeef",
			NoEnrich:    true,
			SkipTotal:   true,
		}
		out := buildPeerSessionsRequest(in)
		if !out.GetSkipTotal() {
			t.Fatal("buildPeerSessionsRequest did not forward SkipTotal")
		}
		if out.GetIncludePeer() {
			t.Fatal("buildPeerSessionsRequest must not forward IncludePeer")
		}
		if out.GetPageToken() != "" {
			t.Fatal("buildPeerSessionsRequest must not forward PageToken")
		}
		if out.GetPageSize() != 50 || !out.GetNoEnrich() {
			t.Fatalf("unexpected peer pagination fields: %+v", out)
		}
	})

	t.Run("PeerSessions forwards skip_total end-to-end to peer GetSessions", func(t *testing.T) {
		n0, n1 := newClusterManagers19370(t, "test-fabric-psk-19949-skiptotal")
		peerStore, err := configstore.New(filepath.Join(t.TempDir(), "peer.conf"))
		if err != nil {
			t.Fatalf("configstore.New peer: %v", err)
		}
		localStore, err := configstore.New(filepath.Join(t.TempDir(), "local.conf"))
		if err != nil {
			t.Fatalf("configstore.New local: %v", err)
		}
		peerDP := &censusCountingCursorDP19949{cursorExpiryDP19275: newCursorExpiryDP19275(3, 1)}
		peerSrv := &Server{
			startTime: time.Now().Add(-time.Minute),
			cluster:   n1,
			store:     peerStore,
			dp:        peerDP,
		}
		host, _ := startRealFabricPeer19370(t, peerSrv)

		localDP := &censusCountingCursorDP19949{cursorExpiryDP19275: newCursorExpiryDP19275(1, 0)}
		localSrv := &Server{
			startTime:        time.Now().Add(-time.Minute),
			cluster:          n0,
			store:            localStore,
			dp:               localDP,
			fabricPeerAddrFn: func() []string { return []string{host} },
		}

		resp, err := localSrv.PeerSessions(context.Background(), &pb.GetSessionsRequest{
			PageSize:  2,
			NoEnrich:  true,
			SkipTotal: true,
		})
		if err != nil {
			t.Fatalf("PeerSessions: %v", err)
		}
		if resp.GetPeerStatus() != pb.PeerFetchStatus_PEER_FETCH_STATUS_OK {
			t.Fatalf("PeerStatus = %v (err=%q), want OK", resp.GetPeerStatus(), resp.GetPeerError())
		}
		peer := resp.GetPeer()
		if peer == nil {
			t.Fatal("expected non-nil Peer response")
		}
		if !peer.GetTotalOmitted() || peer.GetTotal() != 0 {
			t.Fatalf("peer (Total=%d, TotalOmitted=%v), want (0, true)", peer.GetTotal(), peer.GetTotalOmitted())
		}
		if len(peer.GetSessions()) != 2 {
			t.Fatalf("peer sessions = %d, want 2", len(peer.GetSessions()))
		}
		if peerDP.v4CountWalks != 0 || peerDP.v6CountWalks != 0 {
			t.Fatalf("peer census walks = (v4=%d, v6=%d), want (0, 0) when SkipTotal=true",
				peerDP.v4CountWalks, peerDP.v6CountWalks)
		}
	})
}
