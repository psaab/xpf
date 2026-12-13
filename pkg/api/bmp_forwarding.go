package api

// REST endpoints for RFC 7854 BMP provenance receiver and Intent-Based Weighted
// Forwarding Groups (#19579):
//   - GET    /api/v1/state/bmp
//   - GET    /api/v1/state/forwarding
//   - PUT    /api/v1/forwarding/groups/{group}/members/{member}/admin
//   - DELETE /api/v1/forwarding/groups/{group}/members/{member}/admin
//   - POST   /api/v1/forwarding/explain

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/forwarding"
)

const (
	routeForwardingMemberAdminPut    = "PUT /api/v1/forwarding/groups/{group}/members/{member}/admin"
	routeForwardingMemberAdminDelete = "DELETE /api/v1/forwarding/groups/{group}/members/{member}/admin"
)

// canonicalParameterizedRoute maps concrete request paths for parameterized
// REST routes to their registered ServeMux pattern without cleaning or widening
// malformed paths (rejects empty segments, ".", "..", and extra slashes).
func canonicalParameterizedRoute(method, path string) string {
	const prefix = "/api/v1/forwarding/groups/"
	if strings.HasPrefix(path, prefix) && strings.HasSuffix(path, "/admin") {
		rest := strings.TrimPrefix(path, prefix)
		rest = strings.TrimSuffix(rest, "/admin")
		parts := strings.Split(rest, "/")
		if len(parts) == 3 && parts[1] == "members" &&
			validRouteSegment(parts[0]) && validRouteSegment(parts[2]) {
			return method + " /api/v1/forwarding/groups/{group}/members/{member}/admin"
		}
	}
	return method + " " + path
}

func validRouteSegment(seg string) bool {
	return seg != "" && seg != "." && seg != ".." && !strings.ContainsAny(seg, " \t\r\n")
}

// ForwardingAdminRequest is the JSON payload for PUT /api/v1/forwarding/groups/{group}/members/{member}/admin.
type ForwardingAdminRequest struct {
	Admin  string `json:"admin,omitempty"`  // "enabled" | "drain" | "disabled"
	Health string `json:"health,omitempty"` // "degraded" | "healthy"
	Note   string `json:"note,omitempty"`
}

// ForwardingExplainRequest is the JSON payload (or query param set) for POST /api/v1/forwarding/explain.
type ForwardingExplainRequest struct {
	Interface   string `json:"interface"`
	Src         string `json:"src"`
	Dst         string `json:"dst"`
	Proto       string `json:"proto,omitempty"`
	SrcPort     *int   `json:"sport,omitempty"`
	DstPort     *int   `json:"dport,omitempty"`
	Application string `json:"application,omitempty"`
}

// GET /api/v1/state/bmp
func (s *Server) bmpStateHandler(w http.ResponseWriter, r *http.Request) {
	if s.bmpStatusFn == nil {
		writeOK(w, bmp.StatusSnapshot{State: forwarding.EligOff.String()})
		return
	}
	includeProv := r.URL.Query().Get("provenance") == "true" || r.URL.Query().Get("provenance") == "1"
	limit, ok := queryIntStrict(r, "limit", 256)
	if !ok || limit < 0 || limit > 10000 {
		writeError(w, http.StatusBadRequest, "invalid limit parameter (must be 0..10000)")
		return
	}
	writeOK(w, s.bmpStatusFn(includeProv, limit))
}

// GET /api/v1/state/forwarding
func (s *Server) forwardingStateHandler(w http.ResponseWriter, _ *http.Request) {
	mgr := s.forwardingMgr()
	if mgr == nil {
		writeOK(w, forwarding.StateSnapshot{})
		return
	}
	writeOK(w, mgr.State())
}

// PUT /api/v1/forwarding/groups/{group}/members/{member}/admin
func (s *Server) forwardingAdminPutHandler(w http.ResponseWriter, r *http.Request) {
	var req ForwardingAdminRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	mgr := s.forwardingMgr()
	if mgr == nil {
		writeError(w, http.StatusNotFound, "forwarding groups are not configured")
		return
	}
	group := r.PathValue("group")
	member := r.PathValue("member")

	var degraded, setDegraded bool
	switch strings.ToLower(strings.TrimSpace(req.Health)) {
	case "degraded", "degrade":
		degraded, setDegraded = true, true
	case "healthy", "undegrade", "clear":
		degraded, setDegraded = false, true
	case "":
	default:
		writeError(w, http.StatusBadRequest, "health must be degraded or healthy")
		return
	}

	setAdmin := req.Admin != "" || !setDegraded
	admin, err := forwarding.ParseAdminState(req.Admin)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if setAdmin && admin == forwarding.AdminEnabled && !setDegraded {
		degraded, setDegraded = false, true
	}

	if err := mgr.UpdateMemberRuntime(group, member, setAdmin, admin, setDegraded, degraded, req.Note, req.Note); err != nil {
		var drainErr forwarding.ErrConfigDrain
		if errors.As(err, &drainErr) {
			writeError(w, http.StatusConflict, drainErr.Error())
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	statusWord := admin.String()
	if req.Health != "" && req.Admin == "" {
		if degraded {
			statusWord = "degraded"
		} else {
			statusWord = "healthy"
		}
	}
	writeOK(w, map[string]string{
		"status": "member " + statusWord,
		"group":  group,
		"member": member,
	})
}

// DELETE /api/v1/forwarding/groups/{group}/members/{member}/admin
func (s *Server) forwardingAdminDeleteHandler(w http.ResponseWriter, r *http.Request) {
	mgr := s.forwardingMgr()
	if mgr == nil {
		writeError(w, http.StatusNotFound, "forwarding groups are not configured")
		return
	}
	group := r.PathValue("group")
	member := r.PathValue("member")
	if err := mgr.UpdateMemberRuntime(group, member, true, forwarding.AdminEnabled, true, false, "", ""); err != nil {
		var drainErr forwarding.ErrConfigDrain
		if errors.As(err, &drainErr) {
			writeError(w, http.StatusConflict, drainErr.Error())
			return
		}
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeOK(w, map[string]string{
		"status": "member enabled",
		"group":  group,
		"member": member,
	})
}

// POST /api/v1/forwarding/explain
func (s *Server) forwardingExplainHandler(w http.ResponseWriter, r *http.Request) {
	var body ForwardingExplainRequest
	if !decodeJSONBody(w, r, &body) {
		return
	}
	// Allow query parameters as fallback when JSON fields are omitted.
	q := r.URL.Query()
	if body.Interface == "" {
		body.Interface = q.Get("interface")
	}
	if body.Src == "" {
		body.Src = q.Get("src")
	}
	if body.Dst == "" {
		body.Dst = q.Get("dst")
	}
	if body.Proto == "" {
		body.Proto = q.Get("proto")
	}
	if body.Application == "" {
		body.Application = q.Get("application")
	}

	if body.Interface == "" {
		writeError(w, http.StatusBadRequest, "interface is required")
		return
	}
	src, err1 := netip.ParseAddr(body.Src)
	dst, err2 := netip.ParseAddr(body.Dst)
	if err1 != nil || err2 != nil {
		writeError(w, http.StatusBadRequest, "src and dst must be valid IP addresses")
		return
	}
	if src.Is4() != dst.Is4() {
		writeError(w, http.StatusBadRequest, "src and dst must be the same address family")
		return
	}
	proto, ok := parseForwardingProto(body.Proto)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid protocol "+body.Proto)
		return
	}

	var sport, dport uint16
	sportSet := false
	if body.SrcPort != nil {
		if *body.SrcPort < 0 || *body.SrcPort > 65535 {
			writeError(w, http.StatusBadRequest, "sport must be 0..65535")
			return
		}
		sport = uint16(*body.SrcPort)
		sportSet = true
	} else if spStr := q.Get("sport"); spStr != "" {
		n, err := strconv.Atoi(spStr)
		if err != nil || n < 0 || n > 65535 {
			writeError(w, http.StatusBadRequest, "sport must be 0..65535")
			return
		}
		sport = uint16(n)
		sportSet = true
	}
	if body.DstPort != nil {
		if *body.DstPort < 0 || *body.DstPort > 65535 {
			writeError(w, http.StatusBadRequest, "dport must be 0..65535")
			return
		}
		dport = uint16(*body.DstPort)
	} else if dpStr := q.Get("dport"); dpStr != "" {
		n, err := strconv.Atoi(dpStr)
		if err != nil || n < 0 || n > 65535 {
			writeError(w, http.StatusBadRequest, "dport must be 0..65535")
			return
		}
		dport = uint16(n)
	}

	mgr := s.forwardingMgr()
	if mgr == nil {
		writeOK(w, forwarding.ExplainResult{
			Interface: body.Interface,
			Decision:  "fib",
			Definite:  true,
			Note:      "forwarding groups are not configured: traffic is routed normally",
		})
		return
	}
	res, err := mgr.Explain(forwarding.ExplainRequest{
		Interface:   body.Interface,
		Src:         src,
		Dst:         dst,
		Proto:       proto,
		SrcPort:     sport,
		DstPort:     dport,
		SrcPortSet:  sportSet,
		Application: body.Application,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, res)
}

func (s *Server) forwardingMgr() *forwarding.Manager {
	if s.forwardingMgrFn == nil {
		return nil
	}
	return s.forwardingMgrFn()
}

func parseForwardingProto(p string) (uint8, bool) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", "tcp":
		return 6, true
	case "udp":
		return 17, true
	case "icmp":
		return 1, true
	case "icmpv6", "icmp6":
		return 58, true
	case "gre":
		return 47, true
	case "esp":
		return 50, true
	default:
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return 0, false
		}
		return uint8(n), true
	}
}
