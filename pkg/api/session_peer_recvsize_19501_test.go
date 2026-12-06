package api

import (
	"fmt"
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
)

// #19501: REST peerFetchErrorStatus and clearSessionsHandler must not
// misclassify deterministic gRPC transport message-size ResourceExhausted
// refusals as transient peer admission "busy" / HTTP 429.
func TestRESTPeerFetchErrorStatusMessageSizeNotBusy19501(t *testing.T) {
	sizeErrs := []error{
		grpcstatus.Error(codes.ResourceExhausted, "grpc: received message larger than max (4370000 vs. 4194304)"),
		grpcstatus.Error(codes.ResourceExhausted, "grpc: trying to send message larger than max (18874368 vs. 17825792)"),
		grpcstatus.Error(codes.ResourceExhausted, "grpc: received message after decompression larger than max 4194304"),
		grpcstatus.Error(codes.ResourceExhausted, "grpc: message too large (4294967296 bytes)"),
		fmt.Errorf("peer fetch: %w", grpcstatus.Error(codes.ResourceExhausted, "grpc: received message larger than max (4370000 vs. 4194304)")),
	}
	for _, err := range sizeErrs {
		if got := peerFetchErrorStatus(err); got != "unreachable" {
			t.Errorf("peerFetchErrorStatus(%v) = %q, want %q (must not report message-size refusal as busy)",
				err, got, "unreachable")
		}
	}

	// Positive control: genuine admission refusal still reports "busy".
	admissionErr := grpcstatus.Error(codes.ResourceExhausted, "peer session fetch concurrency limit reached; retry shortly")
	if got := peerFetchErrorStatus(admissionErr); got != "busy" {
		t.Errorf("peerFetchErrorStatus(admission refusal) = %q, want %q", got, "busy")
	}
}

func TestRESTClearSessionsDelegatedMessageSizeNot429_19501(t *testing.T) {
	sizeErr := grpcstatus.Error(codes.ResourceExhausted, "grpc: received message larger than max (18874368 vs. 17825792)")
	rr := clearWithDelegateErr9142(t, sizeErr)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("delegated message-size ResourceExhausted -> %d, want 500 (not 429 retry-backoff); body=%s",
			rr.Code, rr.Body.String())
	}

	// Positive control: genuine admission ResourceExhausted still maps to 429.
	admissionErr := grpcstatus.Error(codes.ResourceExhausted, "session scan concurrency limit reached; retry shortly")
	rrBusy := clearWithDelegateErr9142(t, admissionErr)
	if rrBusy.Code != http.StatusTooManyRequests {
		t.Fatalf("delegated admission ResourceExhausted -> %d, want 429; body=%s",
			rrBusy.Code, rrBusy.Body.String())
	}
}
