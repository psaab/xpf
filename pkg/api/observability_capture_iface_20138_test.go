package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const captureIfaceAuthzConfig20138 = `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 10.0.2.1/24;
            }
        }
    }
}
system {
    host-name authz-test;
    login {
        class cap-scoped {
            permissions [ view control ];
            deny-commands "monitor traffic interface ge-0/0/0";
        }
        user opsuser {
            class cap-scoped;
        }
        user adminuser {
            class super-user;
        }
    }
}
`

type recordingCaptureDP20138 struct {
	*fakeObsDP
	mu        sync.Mutex
	startReqs []dpuserspace.CaptureControlRequest
}

func (r *recordingCaptureDP20138) CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error) {
	r.mu.Lock()
	r.startReqs = append(r.startReqs, req)
	r.mu.Unlock()
	return r.fakeObsDP.CaptureStart(req)
}

func (r *recordingCaptureDP20138) starts() []dpuserspace.CaptureControlRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]dpuserspace.CaptureControlRequest, len(r.startReqs))
	copy(out, r.startReqs)
	return out
}

// TestCaptureRequiresInterfaceAndEnforcesScopedDeny_20138 verifies that
// POST /api/v1/capture refuses an omitted interface (CLI parity) rather than
// arming an all-binding capture, and that an interface-scoped deny-commands
// rule refuses both the denied interface and an omitted-interface request
// while still allowing a permitted interface (#20138).
func TestCaptureRequiresInterfaceAndEnforcesScopedDeny_20138(t *testing.T) {
	// Direct handler calls without interface must fail 400 and never arm CaptureStart.
	store := authzStore(t, captureIfaceAuthzConfig20138)
	dp := &recordingCaptureDP20138{fakeObsDP: &fakeObsDP{Manager: dataplane.New()}}
	s := &Server{dp: dp, store: store}

	for _, tc := range []struct {
		name   string
		target string
		body   string
	}{
		{"empty query", "/api/v1/capture?direction=rx", ""},
		{"empty json body", "/api/v1/capture", `{"direction":"rx"}`},
		{"whitespace interface", "/api/v1/capture", `{"interface":"   ","direction":"rx"}`},
	} {
		t.Run("handler_"+tc.name, func(t *testing.T) {
			var req *http.Request
			if tc.body != "" {
				req = httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			} else {
				req = httptest.NewRequest(http.MethodPost, tc.target, nil)
			}
			rec := httptest.NewRecorder()
			s.captureHandler(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
	if got := dp.starts(); len(got) != 0 {
		t.Fatalf("CaptureStart called %d times for missing interface, want 0 (%+v)", len(got), got)
	}

	// captureFormsFromRequest must fail closed when interface is absent.
	bareReq := httptest.NewRequest(http.MethodPost, "/api/v1/capture?direction=rx", nil)
	if forms, ok := captureFormsFromRequest(bareReq, "monitor traffic"); ok || len(forms) != 0 {
		t.Fatalf("captureFormsFromRequest(no interface) = (%v, %v), want (nil, false)", forms, ok)
	}

	// Full middleware check: PermControl class with interface-scoped deny.
	usePasswdFixture(t)
	dpAuthz := &recordingCaptureDP20138{fakeObsDP: &fakeObsDP{Manager: dataplane.New()}}
	srv, _ := authzServer(t, Config{
		Addr:         "127.0.0.1:0",
		Store:        store,
		DP:           dpAuthz,
		PeerLookupFn: fixedPeerUID(4242),
	})
	guarded := srv.mutationAuthzGuard(http.HandlerFunc(srv.captureHandler))
	makeReq := func(target string) *http.Request {
		connCtx := srv.connContext(context.Background(), slotConn{
			client: tcpAddr6974("127.0.0.1", 40238),
			server: tcpAddr6974("127.0.0.1", 8080),
		})
		return httptest.NewRequest(http.MethodPost, target, nil).WithContext(connCtx)
	}

	// Omitted interface must be refused 403 by the gate before CaptureStart.
	recNoIface := httptest.NewRecorder()
	guarded.ServeHTTP(recNoIface, makeReq("/api/v1/capture?direction=rx&count=1&timeout=5"))
	if recNoIface.Code != http.StatusForbidden {
		t.Fatalf("restricted class with no interface status = %d, want 403 (body=%s)", recNoIface.Code, recNoIface.Body.String())
	}

	// Denied interface ge-0/0/0 must be refused 403 by the gate before CaptureStart.
	recDenied := httptest.NewRecorder()
	guarded.ServeHTTP(recDenied, makeReq("/api/v1/capture?interface=ge-0/0/0&direction=rx&count=1&timeout=5"))
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("restricted class on denied ge-0/0/0 status = %d, want 403 (body=%s)", recDenied.Code, recDenied.Body.String())
	}
	if got := dpAuthz.starts(); len(got) != 0 {
		t.Fatalf("CaptureStart called %d times on refused requests, want 0", len(got))
	}

	// Control: permitted interface ge-0/0/1 succeeds and passes a nonempty resolved interface.
	recAllowed := httptest.NewRecorder()
	guarded.ServeHTTP(recAllowed, makeReq("/api/v1/capture?interface=ge-0/0/1&direction=rx&count=1&timeout=5"))
	if recAllowed.Code != http.StatusOK {
		t.Fatalf("restricted class on permitted ge-0/0/1 status = %d, want 200 (body=%s)", recAllowed.Code, recAllowed.Body.String())
	}
	starts := dpAuthz.starts()
	if len(starts) != 1 || starts[0].Interface == "" {
		t.Fatalf("CaptureStart requests = %+v, want 1 request with nonempty resolved Interface", starts)
	}
}
