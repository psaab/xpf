package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/diagcmd"
	"github.com/psaab/xpf/pkg/frr"
)

type ospfRoutingExec20657 struct {
	frr.RecordingExecutor
	fn func(cmd string) (string, error)
}

func (e *ospfRoutingExec20657) Vtysh(_ context.Context, cmd string) (string, error) {
	return e.fn(cmd)
}

// TestRESTOSPFMultiInstanceBusyPreserves429AndMixedStays50020657 pins #20657:
// when default + tenant VRF OSPF instances all fail with ErrVtyshBusy, REST
// GET /api/v1/routing/ospf still returns 429 + Retry-After; a mixed busy plus
// operational failure or all-operational failures return 500; partial success
// returns 200 with an in-band warning.
func TestRESTOSPFMultiInstanceBusyPreserves429AndMixedStays50020657(t *testing.T) {
	store := authzStore(t, `
protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
        }
    }
}
routing-instances {
    tenant-a {
        instance-type virtual-router;
        protocols {
            ospf {
                area 0.0.0.0 {
                    interface ge-0/0/1.0;
                }
            }
        }
    }
}
`)

	t.Run("all_busy_two_instances_returns_429_with_retry_after", func(t *testing.T) {
		withFreshVtyshLimiterAPI9143(t, 1)
		release, err := diagcmd.VtyshLimiter.Acquire()
		if err != nil {
			t.Fatalf("pre-acquire: %v", err)
		}
		defer release()

		s := &Server{
			store: store,
			frr:   frr.NewForTest(t.TempDir()+"/frr.conf", &stubFRRExec9143{}),
		}
		rr := httptest.NewRecorder()
		s.ospfHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/routing/ospf", nil))
		if rr.Code != http.StatusTooManyRequests {
			t.Fatalf("all-busy multi-instance OSPF status = %d, want 429; body=%s", rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Retry-After") == "" {
			t.Errorf("429 response missing Retry-After header")
		}
	})

	t.Run("mixed_busy_and_operational_returns_500", func(t *testing.T) {
		withFreshVtyshLimiterAPI9143(t, 4)
		exec := &ospfRoutingExec20657{
			fn: func(cmd string) (string, error) {
				if strings.Contains(cmd, "tenant-a") {
					return "", errors.New("ospfd down")
				}
				return "", frr.ErrVtyshBusy
			},
		}
		s := &Server{
			store: store,
			frr:   frr.NewForTest(t.TempDir()+"/frr.conf", exec),
		}
		rr := httptest.NewRecorder()
		s.ospfHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/routing/ospf", nil))
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("mixed busy+operational OSPF status = %d, want 500; body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("all_operational_failures_return_500", func(t *testing.T) {
		withFreshVtyshLimiterAPI9143(t, 4)
		exec := &ospfRoutingExec20657{
			fn: func(string) (string, error) { return "", errors.New("zebra unreachable") },
		}
		s := &Server{
			store: store,
			frr:   frr.NewForTest(t.TempDir()+"/frr.conf", exec),
		}
		rr := httptest.NewRecorder()
		s.ospfHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/routing/ospf", nil))
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("all-operational OSPF status = %d, want 500; body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("partial_success_returns_200_with_warning", func(t *testing.T) {
		withFreshVtyshLimiterAPI9143(t, 4)
		exec := &ospfRoutingExec20657{
			fn: func(cmd string) (string, error) {
				if strings.Contains(cmd, "tenant-a") {
					return "", frr.ErrVtyshBusy
				}
				return "Neighbor ID Pri State DeadTime Address Interface\n1.1.1.1 1 Full/DR 35s 10.0.0.2 ge-0-0-0\n", nil
			},
		}
		s := &Server{
			store: store,
			frr:   frr.NewForTest(t.TempDir()+"/frr.conf", exec),
		}
		rr := httptest.NewRecorder()
		s.ospfHandler(rr, httptest.NewRequest(http.MethodGet, "/api/v1/routing/ospf", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("partial-success OSPF status = %d, want 200; body=%s", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "1.1.1.1") || !strings.Contains(rr.Body.String(), "tenant-a") {
			t.Fatalf("partial-success body missing neighbor or warning: %s", rr.Body.String())
		}
	})
}
