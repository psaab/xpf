package grpcapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type grpcObservabilityProvider interface {
	TraceControl(action string, req dpuserspace.TraceControlRequest) (*dpuserspace.TraceControlResponse, error)
	ProfileControl(action string, req dpuserspace.ProfileControlRequest) (*dpuserspace.ProfileControlResponse, error)
}

var _ grpcObservabilityProvider = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

func (s *Server) userspaceObservability() (grpcObservabilityProvider, error) {
	p, ok := s.dpProbe().(grpcObservabilityProvider)
	if !ok {
		return nil, status.Error(codes.Unavailable, "userspace dataplane observability unavailable")
	}
	return p, nil
}

func observabilityStatusError(fallback codes.Code, prefix string, err error) error {
	if errors.Is(err, dpuserspace.ErrObservabilityProtocol) {
		return status.Errorf(codes.Internal, "%s: %v", prefix, err)
	}
	return status.Errorf(fallback, "%s: %v", prefix, err)
}

func (s *Server) showSecurityPacketTrace(buf *strings.Builder) error {
	obs, err := s.userspaceObservability()
	if err != nil {
		return err
	}
	resp, err := obs.TraceControl("status", dpuserspace.TraceControlRequest{})
	if err != nil {
		return observabilityStatusError(codes.FailedPrecondition, "packet-trace status", err)
	}
	dpuserspace.FormatPacketTraceOutput(buf, resp)
	return nil
}

func (s *Server) showDataplaneProfile(buf *strings.Builder) error {
	obs, err := s.userspaceObservability()
	if err != nil {
		return err
	}
	resp, err := obs.ProfileControl("status", dpuserspace.ProfileControlRequest{})
	if err != nil {
		return observabilityStatusError(codes.FailedPrecondition, "dataplane profile status", err)
	}
	dpuserspace.FormatStageProfileOutput(buf, resp)
	return nil
}

func (s *Server) handleSecurityPacketTraceAction(action, target string) (*pb.SystemActionResponse, error) {
	obs, err := s.userspaceObservability()
	if err != nil {
		return nil, err
	}
	var req dpuserspace.TraceControlRequest
	if action == "start" {
		req = dpuserspace.TraceControlRequest{MaxPackets: 64, TimeoutSecs: 60}
		if strings.TrimSpace(target) != "" {
			if err := json.Unmarshal([]byte(target), &req); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid packet-trace options: %v", err)
			}
		}
		if req.MaxPackets > 1024 {
			return nil, status.Error(codes.InvalidArgument, "count must be 1..1024")
		}
		if req.TimeoutSecs > 600 {
			return nil, status.Error(codes.InvalidArgument, "timeout must be 1..600")
		}
		if req.Interface != "" && s.store != nil {
			if cfg := s.store.ActiveConfig(); cfg != nil {
				req.Interface = cfg.ResolveKernelIfName(req.Interface)
			}
		}
	}
	resp, err := obs.TraceControl(action, req)
	if err != nil {
		return nil, observabilityStatusError(codes.InvalidArgument, "packet-trace "+action, err)
	}
	if action == "stop" {
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Packet trace stopped (session=%d, captured=%d/%d)",
				resp.SessionID, resp.CapturedPackets, resp.MaxPackets),
		}, nil
	}
	return &pb.SystemActionResponse{
		Message: fmt.Sprintf("Packet trace started (session=%d, max=%d, remaining=%dms)",
			resp.SessionID, resp.MaxPackets, resp.RemainingMs),
	}, nil
}

func (s *Server) handleDataplaneProfileAction(action, target string) (*pb.SystemActionResponse, error) {
	obs, err := s.userspaceObservability()
	if err != nil {
		return nil, err
	}
	var req dpuserspace.ProfileControlRequest
	if action == "start" {
		req = dpuserspace.ProfileControlRequest{Stride: 16, TimeoutSecs: 60}
		if strings.TrimSpace(target) != "" {
			if err := json.Unmarshal([]byte(target), &req); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid dataplane profile options: %v", err)
			}
		}
		if req.Stride > 1024 {
			return nil, status.Error(codes.InvalidArgument, "stride must be 1..1024")
		}
		if req.TimeoutSecs > 600 {
			return nil, status.Error(codes.InvalidArgument, "timeout must be 1..600")
		}
	}
	resp, err := obs.ProfileControl(action, req)
	if err != nil {
		return nil, observabilityStatusError(codes.InvalidArgument, "dataplane profile "+action, err)
	}
	switch action {
	case "stop":
		return &pb.SystemActionResponse{Message: "Dataplane cycle profiler stopped"}, nil
	case "reset":
		return &pb.SystemActionResponse{Message: "Dataplane cycle profiler counters reset"}, nil
	default:
		return &pb.SystemActionResponse{
			Message: fmt.Sprintf("Dataplane cycle profiler started (stride=1/%d, clock=%s, remaining=%dms)",
				resp.Stride, resp.ClockSource, resp.RemainingMs),
		}, nil
	}
}

func (s *Server) handleObservabilitySystemAction(action, target string) (*pb.SystemActionResponse, error) {
	switch action {
	case "security-packet-trace-start":
		return s.handleSecurityPacketTraceAction("start", target)
	case "security-packet-trace-stop":
		return s.handleSecurityPacketTraceAction("stop", "")
	case "dataplane-profile-start":
		return s.handleDataplaneProfileAction("start", target)
	case "dataplane-profile-stop":
		return s.handleDataplaneProfileAction("stop", "")
	case "dataplane-profile-reset":
		return s.handleDataplaneProfileAction("reset", "")
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown observability action %q", action)
	}
}
