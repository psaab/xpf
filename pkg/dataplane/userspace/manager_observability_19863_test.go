package userspace

import (
	"errors"
	"testing"
)

func TestObservabilityControlRejectsAbsentAndMismatchedReplies_19863(t *testing.T) {
	newMgr := func(resp ControlResponse) (*Manager, *[]ControlRequest) {
		var seen []ControlRequest
		m := &Manager{
			controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
				seen = append(seen, req)
				return resp, nil
			},
		}
		return m, &seen
	}

	t.Run("missing envelope fails all verbs", func(t *testing.T) {
		m, seen := newMgr(ControlResponse{OK: true, Observability: nil})
		if _, err := m.CaptureStart(CaptureControlRequest{Interface: "ge-0-0-0"}); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureStart err = %v, want ErrObservabilityProtocol", err)
		}
		if _, err := m.CaptureDrain(7, 16); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureDrain err = %v, want ErrObservabilityProtocol", err)
		}
		if _, err := m.CaptureStop(7); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureStop err = %v, want ErrObservabilityProtocol", err)
		}
		if _, err := m.TraceControl("status", TraceControlRequest{}); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("TraceControl err = %v, want ErrObservabilityProtocol", err)
		}
		if _, err := m.ProfileControl("status", ProfileControlRequest{}); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("ProfileControl err = %v, want ErrObservabilityProtocol", err)
		}
		if len(*seen) != 5 {
			t.Fatalf("expected 5 transport requests, got %d", len(*seen))
		}
	})

	t.Run("wrong variant fails each verb", func(t *testing.T) {
		mCap, _ := newMgr(ControlResponse{
			OK:            true,
			Observability: &ObservabilityControlResponse{Trace: &TraceControlResponse{}},
		})
		if _, err := mCap.CaptureStart(CaptureControlRequest{}); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureStart with trace reply err = %v, want ErrObservabilityProtocol", err)
		}
		if _, err := mCap.CaptureDrain(1, 8); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureDrain with trace reply err = %v, want ErrObservabilityProtocol", err)
		}
		if _, err := mCap.CaptureStop(1); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureStop with trace reply err = %v, want ErrObservabilityProtocol", err)
		}

		mTrace, _ := newMgr(ControlResponse{
			OK:            true,
			Observability: &ObservabilityControlResponse{Profile: &ProfileControlResponse{}},
		})
		if _, err := mTrace.TraceControl("status", TraceControlRequest{}); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("TraceControl with profile reply err = %v, want ErrObservabilityProtocol", err)
		}

		mProf, _ := newMgr(ControlResponse{
			OK:            true,
			Observability: &ObservabilityControlResponse{Capture: &CaptureControlResponse{SessionID: 3}},
		})
		if _, err := mProf.ProfileControl("status", ProfileControlRequest{}); !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("ProfileControl with capture reply err = %v, want ErrObservabilityProtocol", err)
		}
	})

	t.Run("capture start with zero session id fails", func(t *testing.T) {
		m, seen := newMgr(ControlResponse{
			OK: true,
			Observability: &ObservabilityControlResponse{
				Capture: &CaptureControlResponse{SessionID: 0, Armed: true},
			},
		})
		resp, err := m.CaptureStart(CaptureControlRequest{Interface: "ge-0-0-0"})
		if !errors.Is(err, ErrObservabilityProtocol) {
			t.Fatalf("CaptureStart zero session_id err = %v, want ErrObservabilityProtocol", err)
		}
		if resp != nil {
			t.Fatalf("expected nil response on zero session_id, got %+v", resp)
		}
		if len(*seen) != 1 || (*seen)[0].Observability == nil || (*seen)[0].Observability.Action != "start" {
			t.Fatalf("unexpected follow-up requests after zero-id start: %+v", *seen)
		}
	})

	t.Run("explicit empty status and packetless drain still succeed", func(t *testing.T) {
		mStart, _ := newMgr(ControlResponse{
			OK: true,
			Observability: &ObservabilityControlResponse{
				Capture: &CaptureControlResponse{SessionID: 42, Armed: true, Snaplen: 128},
			},
		})
		started, err := mStart.CaptureStart(CaptureControlRequest{Interface: "ge-0-0-0"})
		if err != nil || started == nil || started.SessionID != 42 {
			t.Fatalf("CaptureStart valid reply = (%+v, %v), want session 42", started, err)
		}

		mDrain, _ := newMgr(ControlResponse{
			OK: true,
			Observability: &ObservabilityControlResponse{
				Capture: &CaptureControlResponse{SessionID: 42, Armed: true, Packets: nil},
			},
		})
		drained, err := mDrain.CaptureDrain(42, 64)
		if err != nil || drained == nil || drained.SessionID != 42 || len(drained.Packets) != 0 {
			t.Fatalf("CaptureDrain packetless reply = (%+v, %v), want valid empty drain", drained, err)
		}

		mStop, _ := newMgr(ControlResponse{
			OK: true,
			Observability: &ObservabilityControlResponse{
				Capture: &CaptureControlResponse{},
			},
		})
		if stopped, err := mStop.CaptureStop(42); err != nil || stopped == nil {
			t.Fatalf("CaptureStop explicit empty reply = (%+v, %v), want nil err", stopped, err)
		}

		mTrace, _ := newMgr(ControlResponse{
			OK: true,
			Observability: &ObservabilityControlResponse{
				Trace: &TraceControlResponse{},
			},
		})
		if tr, err := mTrace.TraceControl("status", TraceControlRequest{}); err != nil || tr == nil || tr.Armed {
			t.Fatalf("TraceControl empty status = (%+v, %v), want valid unarmed status", tr, err)
		}

		mProf, _ := newMgr(ControlResponse{
			OK: true,
			Observability: &ObservabilityControlResponse{
				Profile: &ProfileControlResponse{},
			},
		})
		if pr, err := mProf.ProfileControl("status", ProfileControlRequest{}); err != nil || pr == nil || pr.Armed {
			t.Fatalf("ProfileControl empty status = (%+v, %v), want valid unarmed status", pr, err)
		}
	})
}
