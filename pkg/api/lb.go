package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/psaab/xpf/pkg/lb"
)

// canonicalMutationRouteKey maps a live HTTP method+path onto the registered
// route pattern key used in restMutationPermissions, restMutationBodyLimits,
// and command-regex routing. Non-parameterized routes keep exact-string
// matching (no path cleaning); parameterized LB health-agent routes match only
// strict single-segment identifiers validated by lb.ValidateAgentName (which
// rejects `.`, `..`, whitespace, and non-identifier characters).
func canonicalMutationRouteKey(method, path string) string {
	exact := method + " " + normalizeRESTRoutePath(path)
	if _, ok := restMutationPermissions[exact]; ok {
		return exact
	}
	const prefix = "/api/v1/lb/agents/"
	if !strings.HasPrefix(path, prefix) {
		return exact
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" {
		return exact
	}
	parts := strings.Split(rest, "/")
	switch {
	case len(parts) == 1 && lb.ValidateAgentName(parts[0]) == nil &&
		(method == http.MethodPut || method == http.MethodDelete):
		return method + " /api/v1/lb/agents/{name}"
	case len(parts) == 4 &&
		lb.ValidateAgentName(parts[0]) == nil &&
		parts[1] == "vips" &&
		lb.ValidateAgentName(parts[2]) == nil &&
		parts[3] == "backends:sync" &&
		method == http.MethodPost:
		return "POST /api/v1/lb/agents/{name}/vips/{vip}/backends:sync"
	default:
		return exact
	}
}

// lbConfigMutationLine returns the synthetic Junos configuration line charged
// against a restricted login class's `*-configuration` regexes (#19580/#9154)
// for the three LB health-agent mutation routes.
func lbConfigMutationLine(method, path string) (string, bool) {
	const prefix = "/api/v1/lb/agents/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(path, prefix)
	parts := strings.Split(rest, "/")
	switch {
	case len(parts) == 1 && lb.ValidateAgentName(parts[0]) == nil && method == http.MethodPut:
		return "set services load-balancer", true
	case len(parts) == 1 && lb.ValidateAgentName(parts[0]) == nil && method == http.MethodDelete:
		return "delete services load-balancer", true
	case len(parts) == 4 &&
		lb.ValidateAgentName(parts[0]) == nil &&
		parts[1] == "vips" &&
		lb.ValidateAgentName(parts[2]) == nil &&
		parts[3] == "backends:sync" &&
		method == http.MethodPost:
		return "set services load-balancer vip " + parts[2], true
	default:
		return "", false
	}
}

// lbAgentRequest is the optional JSON body for PUT /api/v1/lb/agents/{name}.
type lbAgentRequest struct {
	TTLSeconds int `json:"ttl_seconds"`
}

// lbBackendsSyncRequest is the JSON body for
// POST /api/v1/lb/agents/{name}/vips/{vip}/backends:sync.
type lbBackendsSyncRequest struct {
	Backends []lb.BackendInput `json:"backends"`
}

func writeLBMutationError(w http.ResponseWriter, err error) {
	var pushErr *lb.DataplanePushError
	if errors.As(err, &pushErr) {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	var vipNF *lb.VIPNotFoundError
	if errors.As(err, &vipNF) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	var agentNF *lb.AgentNotFoundError
	if errors.As(err, &agentNF) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

// PUT /api/v1/lb/agents/{name} — register or refresh a health agent's lease.
func (s *Server) lbAgentPutHandler(w http.ResponseWriter, r *http.Request) {
	var req lbAgentRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if s.lbMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "load-balancer manager not initialized")
		return
	}
	name := r.PathValue("name")
	if err := s.lbMgr.RegisterAgent(name, req.TTLSeconds); err != nil {
		writeLBMutationError(w, err)
		return
	}
	writeOK(w, map[string]string{"status": "agent registered", "name": name})
}

// DELETE /api/v1/lb/agents/{name} — withdraw an agent and all its backends.
func (s *Server) lbAgentDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if s.lbMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "load-balancer manager not initialized")
		return
	}
	name := r.PathValue("name")
	if err := s.lbMgr.UnregisterAgent(name); err != nil {
		writeLBMutationError(w, err)
		return
	}
	writeOK(w, map[string]string{"status": "agent withdrawn", "name": name})
}

// POST /api/v1/lb/agents/{name}/vips/{vip}/backends:sync — declarative live
// backend set for one VIP (empty = withdraw agent's backends for that VIP).
func (s *Server) lbBackendsSyncHandler(w http.ResponseWriter, r *http.Request) {
	var req lbBackendsSyncRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if s.lbMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "load-balancer manager not initialized")
		return
	}
	name := r.PathValue("name")
	vip := r.PathValue("vip")
	if err := s.lbMgr.SyncBackends(name, vip, req.Backends); err != nil {
		writeLBMutationError(w, err)
		return
	}
	writeOK(w, map[string]any{"vip": vip, "backends": len(req.Backends)})
}

// GET /api/v1/state/lb — configured VIPs with effective backends & counters.
func (s *Server) stateLBHandler(w http.ResponseWriter, _ *http.Request) {
	if s.lbMgr == nil {
		writeOK(w, lb.StateSnapshot{})
		return
	}
	writeOK(w, s.lbMgr.State())
}

// GET /api/v1/state/lb/agents — registered external health agents.
func (s *Server) stateLBAgentsHandler(w http.ResponseWriter, _ *http.Request) {
	if s.lbMgr == nil {
		writeOK(w, []lb.AgentInfo{})
		return
	}
	writeOK(w, s.lbMgr.Agents())
}
