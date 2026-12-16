package grpcapi

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func newNTPConfiguredServer20465(t *testing.T) *Server {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("system ntp server 192.0.2.123"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return &Server{store: store}
}

// TestShowNTPPropagatesDiagBusyAndPreservesFallback20465 verifies that showNTP
// propagates errDiagBusy as codes.ResourceExhausted at every limited fork site
// without falling through or returning misleading bare-config success, while
// retaining normal chronyc -> ntpq -> timedatectl fallback on genuine binary
// failures (#20465).
func TestShowNTPPropagatesDiagBusyAndPreservesFallback20465(t *testing.T) {
	s := newNTPConfiguredServer20465(t)

	t.Run("saturated_diag_limiter_returns_resource_exhausted", func(t *testing.T) {
		release := withSaturatedDiagLimiter(t)
		defer release()

		var calls []string
		orig := ntpExecCombinedOutput
		t.Cleanup(func() { ntpExecCombinedOutput = orig })
		ntpExecCombinedOutput = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return combinedOutputTimeout(ctx, name, args...)
		}

		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ntp"})
		if resp != nil || status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("ShowText(ntp) under saturated limiter = (%v, %v), want (nil, ResourceExhausted)", resp, err)
		}
		if len(calls) != 1 || calls[0] != "chronyc tracking" {
			t.Fatalf("exec calls under saturation = %v, want only [chronyc tracking] (no fallback forks)", calls)
		}
	})

	t.Run("busy_on_sources_ntpq_and_timedatectl", func(t *testing.T) {
		cases := []struct {
			name      string
			busyAt    int
			wantCalls int
		}{
			{"chronyc sources busy", 1, 2},
			{"ntpq busy after chronyc failure", 2, 2},
			{"timedatectl busy after chronyc and ntpq failures", 3, 3},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				orig := ntpExecCombinedOutput
				t.Cleanup(func() { ntpExecCombinedOutput = orig })
				calls := 0
				ntpExecCombinedOutput = func(_ context.Context, name string, args ...string) ([]byte, error) {
					calls++
					switch tc.busyAt {
					case 1:
						if name == "chronyc" && len(args) > 0 && args[0] == "tracking" {
							return []byte("Reference ID : 01020304 (ntp)\n"), nil
						}
						return nil, errDiagBusy
					case 2:
						if name == "chronyc" {
							return nil, errors.New("chronyc not found")
						}
						return nil, errDiagBusy
					case 3:
						if name == "chronyc" || name == "ntpq" {
							return nil, errors.New("binary not found")
						}
						return nil, errDiagBusy
					default:
						return nil, errors.New("unexpected")
					}
				}
				resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ntp"})
				if resp != nil || status.Code(err) != codes.ResourceExhausted {
					t.Fatalf("ShowText(ntp) = (%v, %v), want (nil, ResourceExhausted)", resp, err)
				}
				if calls != tc.wantCalls {
					t.Errorf("exec calls = %d, want %d", calls, tc.wantCalls)
				}
			})
		}
	})

	t.Run("genuine_binary_failure_keeps_fallback", func(t *testing.T) {
		orig := ntpExecCombinedOutput
		t.Cleanup(func() { ntpExecCombinedOutput = orig })
		ntpExecCombinedOutput = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "chronyc" {
				return nil, errors.New("chronyc not installed")
			}
			if name == "ntpq" {
				return []byte("*192.0.2.123 .GPS. 1 u 10 64 377 0.5 0.1 0.0\n"), nil
			}
			return nil, errors.New("unexpected timedatectl call")
		}
		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ntp"})
		if err != nil {
			t.Fatalf("ShowText(ntp) fallback error = %v", err)
		}
		if !strings.Contains(resp.GetOutput(), "NTP peers:") || !strings.Contains(resp.GetOutput(), "*192.0.2.123") {
			t.Fatalf("expected ntpq fallback output, got:\n%s", resp.GetOutput())
		}
	})
}
