package api

import (
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/diagcmd"
)

type restCursorExpiryDP19275 struct {
	*dataplane.Manager

	v4Order []dataplane.SessionKey
	v4Vals  map[dataplane.SessionKey]dataplane.SessionValue
	v6Order []dataplane.SessionKeyV6
	v6Vals  map[dataplane.SessionKeyV6]dataplane.SessionValueV6

	failV4MidWalk bool
	failV6MidWalk bool
}

func newRESTCursorExpiryDP19275(nV4, nV6 int) *restCursorExpiryDP19275 {
	d := &restCursorExpiryDP19275{
		Manager: dataplane.New(),
		v4Vals:  make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6Vals:  make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}
	for i := 1; i <= nV4; i++ {
		var k dataplane.SessionKey
		binary.BigEndian.PutUint32(k.SrcIP[:], 0x0a000000|uint32(i))
		k.DstIP = [4]byte{10, 0, 2, 1}
		k.SrcPort = ntohs(uint16(10000 + i))
		k.DstPort = ntohs(443)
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
		k.SrcPort = ntohs(uint16(20000 + i))
		k.DstPort = ntohs(443)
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

func (d *restCursorExpiryDP19275) IsLoaded() bool { return true }

func (d *restCursorExpiryDP19275) deleteV4Key(k dataplane.SessionKey) {
	delete(d.v4Vals, k)
	for i, existing := range d.v4Order {
		if existing == k {
			d.v4Order = append(d.v4Order[:i], d.v4Order[i+1:]...)
			break
		}
	}
}

func (d *restCursorExpiryDP19275) deleteV6Key(k dataplane.SessionKeyV6) {
	delete(d.v6Vals, k)
	for i, existing := range d.v6Order {
		if existing == k {
			d.v6Order = append(d.v6Order[:i], d.v6Order[i+1:]...)
			break
		}
	}
}

func (d *restCursorExpiryDP19275) IterateSessionsFrom(cursor *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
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

func (d *restCursorExpiryDP19275) IterateSessionsV6From(cursor *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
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

func TestRESTSessionsCursorExpiredReturns410Gone19275(t *testing.T) {
	origLimiter := sessionWalkLimiter
	sessionWalkLimiter = diagcmd.NewLimiter(1)
	t.Cleanup(func() { sessionWalkLimiter = origLimiter })

	t.Run("expired v4 cursor returns 410 Gone instead of duplicating rows", func(t *testing.T) {
		dp := newRESTCursorExpiryDP19275(4, 2)
		s := &Server{dp: dp}

		rr1 := httptest.NewRecorder()
		s.sessionsHandler(rr1, httptest.NewRequest("GET", "/api/v1/security/sessions?page_size=2", nil))
		if rr1.Code != http.StatusOK {
			t.Fatalf("page 1: status %d, want 200; body=%s", rr1.Code, rr1.Body.String())
		}
		resp1 := decodeSessions(t, rr1.Body.Bytes())
		if len(resp1.Sessions) != 2 || resp1.NextPageToken == "" {
			t.Fatalf("page 1: len=%d token=%q, want 2 and non-empty", len(resp1.Sessions), resp1.NextPageToken)
		}

		// Expire the cursor key between pages.
		dp.deleteV4Key(dp.v4Order[1])

		rr2 := httptest.NewRecorder()
		s.sessionsHandler(rr2, httptest.NewRequest("GET",
			"/api/v1/security/sessions?page_size=2&page_token="+resp1.NextPageToken, nil))
		if rr2.Code != http.StatusGone {
			t.Fatalf("expired v4 cursor: status %d, want 410 Gone; body=%s", rr2.Code, rr2.Body.String())
		}
		if !strings.Contains(rr2.Body.String(), "cursor expired") {
			t.Fatalf("expired v4 cursor body %q missing explanation", rr2.Body.String())
		}
		if got := sessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("sessionWalkLimiter leaked %d slot(s)", got)
		}
	})

	t.Run("expired v6 cursor returns 410 Gone instead of duplicating rows", func(t *testing.T) {
		dp := newRESTCursorExpiryDP19275(0, 4)
		s := &Server{dp: dp}

		rr1 := httptest.NewRecorder()
		s.sessionsHandler(rr1, httptest.NewRequest("GET", "/api/v1/security/sessions?page_size=2", nil))
		if rr1.Code != http.StatusOK {
			t.Fatalf("page 1: status %d, want 200; body=%s", rr1.Code, rr1.Body.String())
		}
		resp1 := decodeSessions(t, rr1.Body.Bytes())
		if len(resp1.Sessions) != 2 || resp1.NextPageToken == "" {
			t.Fatalf("page 1: len=%d token=%q, want 2 and non-empty", len(resp1.Sessions), resp1.NextPageToken)
		}

		dp.deleteV6Key(dp.v6Order[1])

		rr2 := httptest.NewRecorder()
		s.sessionsHandler(rr2, httptest.NewRequest("GET",
			"/api/v1/security/sessions?page_size=2&page_token="+resp1.NextPageToken, nil))
		if rr2.Code != http.StatusGone {
			t.Fatalf("expired v6 cursor: status %d, want 410 Gone; body=%s", rr2.Code, rr2.Body.String())
		}
		if got := sessionWalkLimiter.InFlight(); got != 0 {
			t.Fatalf("sessionWalkLimiter leaked %d slot(s)", got)
		}
	})

	t.Run("mid-walk v4 and v6 anchor expiry returns 410 Gone", func(t *testing.T) {
		dp4 := newRESTCursorExpiryDP19275(4, 0)
		dp4.failV4MidWalk = true
		s4 := &Server{dp: dp4}
		rr4 := httptest.NewRecorder()
		s4.sessionsHandler(rr4, httptest.NewRequest("GET", "/api/v1/security/sessions?page_size=3", nil))
		if rr4.Code != http.StatusGone {
			t.Fatalf("mid-walk v4 expiry: status %d, want 410 Gone; body=%s", rr4.Code, rr4.Body.String())
		}

		dp6 := newRESTCursorExpiryDP19275(0, 4)
		dp6.failV6MidWalk = true
		s6 := &Server{dp: dp6}
		rr6 := httptest.NewRecorder()
		s6.sessionsHandler(rr6, httptest.NewRequest("GET", "/api/v1/security/sessions?page_size=3", nil))
		if rr6.Code != http.StatusGone {
			t.Fatalf("mid-walk v6 expiry: status %d, want 410 Gone; body=%s", rr6.Code, rr6.Body.String())
		}
	})
}

func TestRESTSessionsCursorPaginationMatrix19275(t *testing.T) {
	cases := []struct {
		name     string
		nV4, nV6 int
		pageSize int
	}{
		{"empty map", 0, 0, 2},
		{"v4 only exact boundary", 4, 0, 2},
		{"v6 only exact boundary", 0, 4, 2},
		{"v4+v6 transition", 3, 3, 2},
		{"single page covers all", 2, 1, 5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dp := newRESTCursorExpiryDP19275(tc.nV4, tc.nV6)
			s := &Server{dp: dp}

			seen := map[uint64]int{}
			token := ""
			for page := 0; page < 20; page++ {
				url := "/api/v1/security/sessions?page_size=" + string(rune('0'+tc.pageSize))
				if token != "" {
					url += "&page_token=" + token
				}
				rr := httptest.NewRecorder()
				s.sessionsHandler(rr, httptest.NewRequest("GET", url, nil))
				if rr.Code != http.StatusOK {
					t.Fatalf("page %d: status %d, want 200; body=%s", page, rr.Code, rr.Body.String())
				}
				resp := decodeSessions(t, rr.Body.Bytes())
				if len(resp.Sessions) > tc.pageSize {
					t.Fatalf("page %d returned %d rows > pageSize %d", page, len(resp.Sessions), tc.pageSize)
				}
				for _, se := range resp.Sessions {
					seen[se.SessionID]++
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
