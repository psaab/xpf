package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const captureReauthConfigOperator20050 = `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
}
system {
    host-name authz-test;
    login {
        class cap-ops {
            permissions [ view control ];
        }
        user opsuser {
            class cap-ops;
        }
        user adminuser {
            class super-user;
        }
    }
}
`

const captureReauthConfigDemoted20050 = `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
}
system {
    host-name authz-test;
    login {
        user opsuser {
            class read-only;
        }
        user adminuser {
            class super-user;
        }
    }
}
`

const captureReauthConfigDeleted20050 = `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
}
system {
    host-name authz-test;
    login {
        user adminuser {
            class super-user;
        }
    }
}
`

const captureReauthConfigDenyIface20050 = `
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
}
system {
    host-name authz-test;
    login {
        class cap-ops {
            permissions [ view control ];
            deny-commands "monitor traffic interface ge-0/0/0";
        }
        user opsuser {
            class cap-ops;
        }
        user adminuser {
            class super-user;
        }
    }
}
`

type armedCaptureObsDP20050 struct {
	*dataplane.Manager
	mu           sync.Mutex
	startedCh    chan struct{}
	startedOnce  sync.Once
	captureStops []uint64
}

func newArmedCaptureObsDP20050() *armedCaptureObsDP20050 {
	return &armedCaptureObsDP20050{
		Manager:   dataplane.New(),
		startedCh: make(chan struct{}),
	}
}

func (f *armedCaptureObsDP20050) CaptureStart(req dpuserspace.CaptureControlRequest) (*dpuserspace.CaptureControlResponse, error) {
	f.startedOnce.Do(func() { close(f.startedCh) })
	return &dpuserspace.CaptureControlResponse{
		SessionID:  20050,
		Armed:      true,
		MaxPackets: req.MaxPackets,
		Snaplen:    req.Snaplen,
	}, nil
}

func (f *armedCaptureObsDP20050) CaptureDrain(sessionID uint64, drainMax uint32) (*dpuserspace.CaptureControlResponse, error) {
	return &dpuserspace.CaptureControlResponse{
		SessionID: sessionID,
		Armed:     true,
	}, nil
}

func (f *armedCaptureObsDP20050) CaptureStop(sessionID uint64) (*dpuserspace.CaptureControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.captureStops = append(f.captureStops, sessionID)
	return &dpuserspace.CaptureControlResponse{SessionID: sessionID, Armed: false}, nil
}

func (f *armedCaptureObsDP20050) TraceControl(string, dpuserspace.TraceControlRequest) (*dpuserspace.TraceControlResponse, error) {
	return &dpuserspace.TraceControlResponse{}, nil
}

func (f *armedCaptureObsDP20050) ProfileControl(string, dpuserspace.ProfileControlRequest) (*dpuserspace.ProfileControlResponse, error) {
	return &dpuserspace.ProfileControlResponse{}, nil
}

func (f *armedCaptureObsDP20050) stops() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]uint64, len(f.captureStops))
	copy(out, f.captureStops)
	return out
}

func commitConfigOverride20050(t *testing.T, store *configstore.Store, cfgText string) {
	t.Helper()
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(cfgText); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()
}

func startGuardedCapture20050(
	t *testing.T,
	s *Server,
	dp *armedCaptureObsDP20050,
	target string,
	body string,
) (finished chan struct{}, rec *httptest.ResponseRecorder) {
	t.Helper()
	finished = make(chan struct{})
	connCtx := s.connContext(context.Background(), slotConn{
		client: tcpAddr6974("127.0.0.1", 40250),
		server: tcpAddr6974("127.0.0.1", 8080),
	})
	ctx, cancel := context.WithCancel(connCtx)
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("guarded capture did not return after cleanup cancel")
		}
	})
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	var req *http.Request
	if bodyReader != nil {
		req = httptest.NewRequest(http.MethodPost, target, bodyReader).WithContext(ctx)
	} else {
		req = httptest.NewRequest(http.MethodPost, target, nil).WithContext(ctx)
	}
	rec = httptest.NewRecorder()
	guarded := s.mutationAuthzGuard(http.HandlerFunc(s.captureHandler))
	go func() {
		defer close(finished)
		guarded.ServeHTTP(rec, req)
	}()
	select {
	case <-dp.startedCh:
	case <-finished:
		t.Fatalf("capture exited before arming (status=%d body=%s)", rec.Code, rec.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("capture never armed")
	}
	return finished, rec
}

// TestCaptureStreamTerminatedOnRevocation_20050 verifies that an armed
// POST /api/v1/capture stream stops and calls CaptureStop within one re-auth
// tick when the principal is demoted, deleted, or denied by a newly committed
// command regex on retained request inputs (#20050).
func TestCaptureStreamTerminatedOnRevocation_20050(t *testing.T) {
	cases := []struct {
		name      string
		target    string
		body      string
		newConfig string
	}{
		{
			name:      "class demoted to read-only",
			target:    "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=0&timeout=600",
			newConfig: captureReauthConfigDemoted20050,
		},
		{
			name:      "user deleted from login model",
			target:    "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=0&timeout=600",
			newConfig: captureReauthConfigDeleted20050,
		},
		{
			name:      "command regex denies retained JSON body interface",
			target:    "/api/v1/capture",
			body:      `{"interface":"ge-0/0/0","direction":"rx","count":0,"timeout":600}`,
			newConfig: captureReauthConfigDenyIface20050,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			usePasswdFixture(t)
			shortenReadReauth9051(t)
			store := authzStore(t, captureReauthConfigOperator20050)
			dp := newArmedCaptureObsDP20050()
			s, _ := authzServer(t, Config{
				Addr:         "127.0.0.1:0",
				Store:        store,
				DP:           dp,
				PeerLookupFn: fixedPeerUID(4242),
			})

			finished, _ := startGuardedCapture20050(t, s, dp, tc.target, tc.body)
			commitConfigOverride20050(t, store, tc.newConfig)

			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatalf("capture stream outlived revocation (%s)", tc.name)
			}
			stops := dp.stops()
			if len(stops) != 1 || stops[0] != 20050 {
				t.Fatalf("captureStops = %v, want [20050] after revocation", stops)
			}
		})
	}
}

// TestCaptureStreamAuthorizedNotTerminated_20050 verifies narrowness: an
// authorized operator's open capture stream is not cancelled across multiple
// re-authorization ticks (#20050).
func TestCaptureStreamAuthorizedNotTerminated_20050(t *testing.T) {
	usePasswdFixture(t)
	shortenReadReauth9051(t)
	store := authzStore(t, captureReauthConfigOperator20050)
	dp := newArmedCaptureObsDP20050()
	s, _ := authzServer(t, Config{
		Addr:         "127.0.0.1:0",
		Store:        store,
		DP:           dp,
		PeerLookupFn: fixedPeerUID(4242),
	})

	finished, _ := startGuardedCapture20050(t, s, dp, "/api/v1/capture?interface=ge-0/0/0&direction=rx&count=0&timeout=600", "")
	select {
	case <-finished:
		t.Fatalf("authorized capture stream terminated prematurely within %v", 10*readReauthInterval9051)
	case <-time.After(10 * readReauthInterval9051):
	}
}
