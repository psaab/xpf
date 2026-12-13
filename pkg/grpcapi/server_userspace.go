package grpcapi

import (
	"fmt"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func (s *Server) userspaceDataplaneStatus() (dpuserspace.ProcessStatus, error) {
	provider, ok := s.dpProbe().(userspaceStatusProvider)
	if !ok {
		return dpuserspace.ProcessStatus{}, fmt.Errorf("userspace status unavailable")
	}
	return provider.Status()
}

func (s *Server) userspaceDataplaneFIB() (uint32, []dpuserspace.FibRouteWire, error) {
	provider, ok := s.dpProbe().(userspaceFIBProvider)
	if !ok {
		return 0, nil, fmt.Errorf("userspace helper FIB unavailable")
	}
	return provider.DumpFIB()
}

func (s *Server) userspaceDataplaneControl() (userspaceControlProvider, error) {
	provider, ok := s.dpProbe().(userspaceControlProvider)
	if !ok {
		return nil, fmt.Errorf("userspace dataplane control unavailable")
	}
	return provider, nil
}
