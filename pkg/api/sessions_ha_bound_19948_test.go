package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
)

type cursorCapableOneSessionDP19948 struct {
	*oneSessionDP
}

func (d *cursorCapableOneSessionDP19948) IterateSessionsFrom(cursor *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	if cursor != nil {
		return nil
	}
	return d.IterateSessions(fn)
}

func (d *cursorCapableOneSessionDP19948) IterateSessionsV6From(cursor *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return nil
}

func TestRESTSessionListPeerPageBoundParity_19948(t *testing.T) {
	newServer := func(cursorCapable bool) (*Server, *fakeClusterSessionService) {
		fake := &fakeClusterSessionService{
			getResp: &pb.GetSessionsResponse{
				Peer: &pb.GetSessionsResponse{NodeId: 2, Total: 1},
			},
		}
		var dp apiRuntimeDataPlane = &oneSessionDP{Manager: dataplane.New()}
		if cursorCapable {
			dp = &cursorCapableOneSessionDP19948{oneSessionDP: &oneSessionDP{Manager: dataplane.New()}}
		}
		s := &Server{
			dp:               dp,
			eventBuf:         logging.NewEventBuffer(8),
			nodeIDFn:         func() int { return 1 },
			clusterSessionFn: func() ClusterSessionService { return fake },
		}
		return s, fake
	}

	t.Run("offset mode local and peer bounds match across omitted, zero, 1000, 10001, and 2^32+1", func(t *testing.T) {
		cases := []struct {
			name      string
			url       string
			wantLimit int
		}{
			{name: "omitted", url: "/api/v1/security/sessions?include_peer=true", wantLimit: 100},
			{name: "zero", url: "/api/v1/security/sessions?include_peer=true&limit=0", wantLimit: 100},
			{name: "1000", url: "/api/v1/security/sessions?include_peer=true&limit=1000", wantLimit: 1000},
			{name: "10001_clamped", url: "/api/v1/security/sessions?include_peer=true&limit=10001", wantLimit: 10000},
			{name: "uint32_overflow_4294967297", url: "/api/v1/security/sessions?include_peer=true&limit=4294967297", wantLimit: 10000},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s, fake := newServer(false)
				rr := httptest.NewRecorder()
				s.sessionsHandler(rr, httptest.NewRequest(http.MethodGet, tc.url, nil))
				if rr.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
				}
				resp := decodeSessions(t, rr.Body.Bytes())
				if resp.Limit != tc.wantLimit {
					t.Fatalf("local resp.Limit = %d, want %d", resp.Limit, tc.wantLimit)
				}
				if len(resp.Sessions) != 1 {
					t.Fatalf("local sessions = %d, want 1 (limit=0 must use consistent default 100, not 0)", len(resp.Sessions))
				}
				if !fake.peerGetCalled || fake.getReq == nil {
					t.Fatal("expected peer fetch on first page")
				}
				if int(fake.getReq.GetLimit()) != tc.wantLimit {
					t.Fatalf("peer req.Limit = %d, want %d (must equal local bound)", fake.getReq.GetLimit(), tc.wantLimit)
				}
				if fake.getReq.GetPageSize() != 0 {
					t.Fatalf("peer req.PageSize = %d, want 0 in offset mode", fake.getReq.GetPageSize())
				}
			})
		}
	})

	t.Run("cursor mode local and peer bounds match across zero, 1000, 10001, and 2^32+1", func(t *testing.T) {
		cases := []struct {
			name         string
			url          string
			wantPageSize int
			wantLimit    int
		}{
			{name: "page_size_zero_falls_back_to_offset_default_100", url: "/api/v1/security/sessions?include_peer=true&page_size=0", wantPageSize: 0, wantLimit: 100},
			{name: "1000", url: "/api/v1/security/sessions?include_peer=true&page_size=1000", wantPageSize: 1000, wantLimit: 0},
			{name: "10001_clamped", url: "/api/v1/security/sessions?include_peer=true&page_size=10001", wantPageSize: 10000, wantLimit: 0},
			{name: "uint32_overflow_4294967297", url: "/api/v1/security/sessions?include_peer=true&page_size=4294967297", wantPageSize: 10000, wantLimit: 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s, fake := newServer(true)
				rr := httptest.NewRecorder()
				s.sessionsHandler(rr, httptest.NewRequest(http.MethodGet, tc.url, nil))
				if rr.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
				}
				resp := decodeSessions(t, rr.Body.Bytes())
				if resp.PageSize != tc.wantPageSize || resp.Limit != tc.wantLimit {
					t.Fatalf("local resp (PageSize=%d, Limit=%d), want (%d, %d)",
						resp.PageSize, resp.Limit, tc.wantPageSize, tc.wantLimit)
				}
				if !fake.peerGetCalled || fake.getReq == nil {
					t.Fatal("expected peer fetch on first page")
				}
				if int(fake.getReq.GetPageSize()) != tc.wantPageSize || int(fake.getReq.GetLimit()) != tc.wantLimit {
					t.Fatalf("peer req (PageSize=%d, Limit=%d), want (%d, %d)",
						fake.getReq.GetPageSize(), fake.getReq.GetLimit(), tc.wantPageSize, tc.wantLimit)
				}
			})
		}
	})

	t.Run("subsequent pages in offset and cursor modes do not refetch peer", func(t *testing.T) {
		sOff, fakeOff := newServer(false)
		rrOff := httptest.NewRecorder()
		sOff.sessionsHandler(rrOff, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?include_peer=true&limit=100&offset=10", nil))
		if rrOff.Code != http.StatusOK {
			t.Fatalf("offset page 2 status = %d, want 200", rrOff.Code)
		}
		if fakeOff.peerGetCalled {
			t.Fatal("offset subsequent page must not refetch peer")
		}

		sCur, fakeCur := newServer(true)
		tok := encodePageTokenV4(dataplane.SessionKey{SrcPort: 1})
		rrCur := httptest.NewRecorder()
		sCur.sessionsHandler(rrCur, httptest.NewRequest(http.MethodGet, "/api/v1/security/sessions?include_peer=true&page_size=10&page_token="+tok, nil))
		if rrCur.Code != http.StatusOK {
			t.Fatalf("cursor page 2 status = %d, want 200 (body=%s)", rrCur.Code, rrCur.Body.String())
		}
		if fakeCur.peerGetCalled {
			t.Fatal("cursor subsequent page must not refetch peer")
		}
	})
}
