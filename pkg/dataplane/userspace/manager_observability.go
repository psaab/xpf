package userspace

import (
	"errors"
	"fmt"
)

// ErrObservabilityProtocol indicates a malformed OK observability control reply
// from the userspace dataplane helper (missing envelope, mismatched variant, or
// zero capture session ID on start) (#19863).
var ErrObservabilityProtocol = errors.New("userspace observability protocol error")

// ObservabilityProtocolError describes a specific observability RPC reply
// validation failure while matching errors.Is(err, ErrObservabilityProtocol).
type ObservabilityProtocolError struct {
	Verb   string
	Action string
	Reason string
}

func (e *ObservabilityProtocolError) Error() string {
	if e.Action != "" {
		return fmt.Sprintf("observability %s (%s): %s", e.Verb, e.Action, e.Reason)
	}
	return fmt.Sprintf("observability %s: %s", e.Verb, e.Reason)
}

func (e *ObservabilityProtocolError) Unwrap() error {
	return ErrObservabilityProtocol
}

func validateObservabilityResponse(verb, action string, obs *ObservabilityControlResponse) error {
	if obs == nil {
		return &ObservabilityProtocolError{
			Verb:   verb,
			Action: action,
			Reason: "helper returned OK with missing observability response envelope",
		}
	}
	switch verb {
	case "observability_capture":
		if obs.Capture == nil {
			return &ObservabilityProtocolError{
				Verb:   verb,
				Action: action,
				Reason: "helper returned OK without capture response payload",
			}
		}
		if action == "start" && obs.Capture.SessionID == 0 {
			return &ObservabilityProtocolError{
				Verb:   verb,
				Action: action,
				Reason: "helper returned capture start response with zero session_id",
			}
		}
	case "observability_trace":
		if obs.Trace == nil {
			return &ObservabilityProtocolError{
				Verb:   verb,
				Action: action,
				Reason: "helper returned OK without trace response payload",
			}
		}
	case "observability_profile":
		if obs.Profile == nil {
			return &ObservabilityProtocolError{
				Verb:   verb,
				Action: action,
				Reason: "helper returned OK without profile response payload",
			}
		}
	default:
		if obs.Capture == nil && obs.Trace == nil && obs.Profile == nil {
			return &ObservabilityProtocolError{
				Verb:   verb,
				Action: action,
				Reason: "helper returned OK with empty observability response payload",
			}
		}
	}
	return nil
}

// ObservabilityControl runs one observability RPC (`observability_capture`,
// `observability_trace`, or `observability_profile`) against the running
// userspace dataplane helper (#19586, #19863).
func (m *Manager) ObservabilityControl(verb string, req ObservabilityControlRequest) (*ObservabilityControlResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.proc == nil && m.controlLockedTransportHook == nil {
		return nil, errors.New("userspace dataplane helper not running")
	}
	reqCopy := req
	resp, err := m.requestDetailedLocked(ControlRequest{
		Type:           verb,
		SuppressStatus: true,
		Observability:  &reqCopy,
	})
	if err != nil {
		return nil, err
	}
	if err := validateObservabilityResponse(verb, req.Action, resp.Observability); err != nil {
		return nil, err
	}
	return resp.Observability, nil
}

// CaptureStart arms in-dataplane AF_XDP packet capture.
func (m *Manager) CaptureStart(req CaptureControlRequest) (*CaptureControlResponse, error) {
	r := req
	resp, err := m.ObservabilityControl("observability_capture", ObservabilityControlRequest{
		Action:  "start",
		Capture: &r,
	})
	if err != nil {
		return nil, err
	}
	return resp.Capture, nil
}

// CaptureDrain drains buffered captured packets from all worker SPSC rings for
// `sessionID` and refreshes the helper's active-client lease.
func (m *Manager) CaptureDrain(sessionID uint64, drainMax uint32) (*CaptureControlResponse, error) {
	resp, err := m.ObservabilityControl("observability_capture", ObservabilityControlRequest{
		Action:  "drain",
		Capture: &CaptureControlRequest{SessionID: sessionID, DrainMax: drainMax},
	})
	if err != nil {
		return nil, err
	}
	return resp.Capture, nil
}

// CaptureStop disarms in-dataplane AF_XDP packet capture (scoped by sessionID when non-zero).
func (m *Manager) CaptureStop(sessionID uint64) (*CaptureControlResponse, error) {
	resp, err := m.ObservabilityControl("observability_capture", ObservabilityControlRequest{
		Action:  "stop",
		Capture: &CaptureControlRequest{SessionID: sessionID},
	})
	if err != nil {
		return nil, err
	}
	return resp.Capture, nil
}

// TraceControl executes start/stop/status for per-packet pipeline stage tracing.
func (m *Manager) TraceControl(action string, req TraceControlRequest) (*TraceControlResponse, error) {
	r := req
	resp, err := m.ObservabilityControl("observability_trace", ObservabilityControlRequest{
		Action: action,
		Trace:  &r,
	})
	if err != nil {
		return nil, err
	}
	return resp.Trace, nil
}

// ProfileControl executes start/stop/reset/status for the per-stage cycle profiler.
func (m *Manager) ProfileControl(action string, req ProfileControlRequest) (*ProfileControlResponse, error) {
	r := req
	resp, err := m.ObservabilityControl("observability_profile", ObservabilityControlRequest{
		Action:  action,
		Profile: &r,
	})
	if err != nil {
		return nil, err
	}
	return resp.Profile, nil
}

// LegacyDataPlaneAdapter forwarding methods for CLI and REST surfaces.

func (a *LegacyDataPlaneAdapter) CaptureStart(req CaptureControlRequest) (*CaptureControlResponse, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.CaptureStart(req)
}

func (a *LegacyDataPlaneAdapter) CaptureDrain(sessionID uint64, drainMax uint32) (*CaptureControlResponse, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.CaptureDrain(sessionID, drainMax)
}

func (a *LegacyDataPlaneAdapter) CaptureStop(sessionID uint64) (*CaptureControlResponse, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.CaptureStop(sessionID)
}

func (a *LegacyDataPlaneAdapter) TraceControl(action string, req TraceControlRequest) (*TraceControlResponse, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.TraceControl(action, req)
}

func (a *LegacyDataPlaneAdapter) ProfileControl(action string, req ProfileControlRequest) (*ProfileControlResponse, error) {
	m, err := a.managerOrErr()
	if err != nil {
		return nil, err
	}
	return m.ProfileControl(action, req)
}
