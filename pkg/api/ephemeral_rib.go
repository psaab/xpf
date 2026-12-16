package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// EphemeralSourceRequest registers or refreshes a named ephemeral RIB source.
type EphemeralSourceRequest struct {
	// Preference sets the Junos-style route preference (1..255, lower wins).
	// Zero defaults to routing.DefaultEphemeralPreference (150).
	Preference int `json:"preference,omitempty"`
	// TTLSeconds is the mandatory lease duration in seconds (5..3600).
	TTLSeconds int `json:"ttl_seconds"`
}

// EphemeralSourceInfo describes one registered ephemeral RIB route source.
type EphemeralSourceInfo struct {
	Name       string `json:"name"`
	Preference int    `json:"preference"`
	TTLSeconds int    `json:"ttl_seconds"`
	ExpiresAt  string `json:"expires_at"`
	UpdatedAt  string `json:"updated_at"`
	RouteCount int    `json:"route_count"`
}

// EphemeralNextHopSpec is one JSON next-hop entry for an ephemeral route.
type EphemeralNextHopSpec struct {
	Address   string `json:"address,omitempty"`
	Interface string `json:"interface,omitempty"`
	Weight    uint16 `json:"weight,omitempty"`
}

// EphemeralRouteSpec is one JSON route submitted to the ephemeral RIB.
type EphemeralRouteSpec struct {
	Table      string                 `json:"table,omitempty"`
	Prefix     string                 `json:"prefix"`
	NextHop    string                 `json:"next_hop,omitempty"` // shorthand for single-path Address
	NextHops   []EphemeralNextHopSpec `json:"next_hops,omitempty"`
	Discard    bool                   `json:"discard,omitempty"`
	Preference int                    `json:"preference,omitempty"`
	Metric     uint32                 `json:"metric,omitempty"`
	Tag        uint32                 `json:"tag,omitempty"`
}

// EphemeralRoutesRequest is the JSON request body for pushing or syncing
// ephemeral routes for a source.
type EphemeralRoutesRequest struct {
	Routes []EphemeralRouteSpec `json:"routes"`
}

// EphemeralApplyResult reports the outcome of an ephemeral route push/sync.
type EphemeralApplyResult struct {
	Source     string `json:"source"`
	Installed  int    `json:"installed"`
	Withdrawn  int    `json:"withdrawn"`
	RouteCount int    `json:"route_count"`
	ExpiresAt  string `json:"expires_at"`
}

// EphemeralRouteView is the JSON representation of one ephemeral RIB candidate.
type EphemeralRouteView struct {
	Source     string                 `json:"source"`
	Table      string                 `json:"table"`
	TableID    int                    `json:"table_id"`
	Prefix     string                 `json:"prefix"`
	NextHops   []EphemeralNextHopSpec `json:"next_hops,omitempty"`
	Discard    bool                   `json:"discard,omitempty"`
	Preference int                    `json:"preference"`
	Metric     uint32                 `json:"metric,omitempty"`
	Tag        uint32                 `json:"tag,omitempty"`
	Active     bool                   `json:"active"`
}

// EphemeralSourceDetail pairs source metadata with its currently stored routes.
type EphemeralSourceDetail struct {
	Source EphemeralSourceInfo  `json:"source"`
	Routes []EphemeralRouteView `json:"routes"`
}

func (s *Server) ephemeralRIBTableResolver(table string) (int, error) {
	if id, err := routing.DefaultEphemeralTableResolver(table); err == nil {
		return id, nil
	}
	if s != nil && s.store != nil {
		if cfg := s.store.ActiveConfig(); cfg != nil {
			// Strip optional Junos `.inet.0` / `.inet6.0` suffix when looking up a VRF.
			name := strings.TrimSuffix(strings.TrimSuffix(table, ".inet6.0"), ".inet.0")
			for _, ri := range cfg.RoutingInstances {
				if ri != nil && ri.Name == name {
					return config.StableRoutingInstanceTableID(ri.Name), nil
				}
			}
		}
	}
	return 0, fmt.Errorf("unknown routing table/VRF %q", table)
}

func (s *Server) ephemeralRIBStore() *routing.EphemeralRIB {
	if s == nil {
		return nil
	}
	return s.ephemeralRIB
}

func toEphemeralSourceInfo(src routing.EphemeralSource) EphemeralSourceInfo {
	return EphemeralSourceInfo{
		Name:       src.Name,
		Preference: src.Preference,
		TTLSeconds: int(src.TTL / time.Second),
		ExpiresAt:  src.ExpiresAt.UTC().Format(time.RFC3339),
		UpdatedAt:  src.UpdatedAt.UTC().Format(time.RFC3339),
		RouteCount: src.RouteCount,
	}
}

func toEphemeralRouteView(c routing.EphemeralRouteCandidate) EphemeralRouteView {
	hops := make([]EphemeralNextHopSpec, 0, len(c.NextHops))
	for _, nh := range c.NextHops {
		spec := EphemeralNextHopSpec{
			Interface: nh.Interface,
			Weight:    nh.Weight,
		}
		if nh.Address.IsValid() {
			spec.Address = nh.Address.String()
		}
		hops = append(hops, spec)
	}
	return EphemeralRouteView{
		Source:     c.Source,
		Table:      c.Table,
		TableID:    c.TableID,
		Prefix:     c.Prefix.String(),
		NextHops:   hops,
		Discard:    c.Discard,
		Preference: c.Preference,
		Metric:     c.Metric,
		Tag:        c.Tag,
		Active:     c.Active,
	}
}

func parseEphemeralRouteSpecs(specs []EphemeralRouteSpec) ([]routing.EphemeralRoute, error) {
	out := make([]routing.EphemeralRoute, 0, len(specs))
	for i, sp := range specs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(sp.Prefix))
		if err != nil {
			return nil, fmt.Errorf("routes[%d]: invalid prefix %q: %w", i, sp.Prefix, err)
		}
		var hops []routing.EphemeralNextHop
		if len(sp.NextHops) > 0 {
			hops = make([]routing.EphemeralNextHop, 0, len(sp.NextHops))
			for j, h := range sp.NextHops {
				var addr netip.Addr
				if s := strings.TrimSpace(h.Address); s != "" {
					a, err := netip.ParseAddr(s)
					if err != nil {
						return nil, fmt.Errorf("routes[%d].next_hops[%d]: invalid address %q: %w", i, j, h.Address, err)
					}
					addr = a
				}
				hops = append(hops, routing.EphemeralNextHop{
					Address:   addr,
					Interface: strings.TrimSpace(h.Interface),
					Weight:    h.Weight,
				})
			}
		} else if nh := strings.TrimSpace(sp.NextHop); nh != "" {
			a, err := netip.ParseAddr(nh)
			if err != nil {
				return nil, fmt.Errorf("routes[%d]: invalid next_hop %q: %w", i, sp.NextHop, err)
			}
			hops = []routing.EphemeralNextHop{{Address: a, Weight: 1}}
		}
		out = append(out, routing.EphemeralRoute{
			Table:      sp.Table,
			Prefix:     pfx,
			NextHops:   hops,
			Discard:    sp.Discard,
			Preference: sp.Preference,
			Metric:     sp.Metric,
			Tag:        sp.Tag,
		})
	}
	return out, nil
}

func writeEphemeralError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, routing.ErrEphemeralSourceDaemonOwned):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, routing.ErrEphemeralSourceNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, routing.ErrEphemeralCapacityExceeded):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, routing.ErrEphemeralFIBApply):
		writeError(w, http.StatusBadGateway, err.Error())
	case errors.Is(err, routing.ErrEphemeralClosed):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) ephemeralSourcesListHandler(w http.ResponseWriter, _ *http.Request) {
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	sources := rib.Sources()
	out := make([]EphemeralSourceInfo, 0, len(sources))
	for _, src := range sources {
		out = append(out, toEphemeralSourceInfo(src))
	}
	writeOK(w, out)
}

func (s *Server) ephemeralSourceGetHandler(w http.ResponseWriter, r *http.Request) {
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	source := r.PathValue("source")
	src, routes, ok := rib.Source(source)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("ephemeral RIB source %q not found", source))
		return
	}
	views := make([]EphemeralRouteView, 0, len(routes))
	for _, rt := range routes {
		views = append(views, toEphemeralRouteView(rt))
	}
	writeOK(w, EphemeralSourceDetail{
		Source: toEphemeralSourceInfo(src),
		Routes: views,
	})
}

func (s *Server) ephemeralSourcePutHandler(w http.ResponseWriter, r *http.Request) {
	var req EphemeralSourceRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	if req.TTLSeconds < 0 || int64(req.TTLSeconds) > config.MaxDurationSeconds {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ttl_seconds %d out of range (max %d)", req.TTLSeconds, config.MaxDurationSeconds))
		return
	}
	source := r.PathValue("source")
	if err := routing.ValidateExternalEphemeralSourceName(source); err != nil {
		writeEphemeralError(w, err)
		return
	}
	src, err := rib.RegisterSource(source, req.Preference, config.SecondsToDuration(req.TTLSeconds, 0))
	if err != nil {
		writeEphemeralError(w, err)
		return
	}
	writeOK(w, toEphemeralSourceInfo(src))
}

func (s *Server) ephemeralSourceDeleteHandler(w http.ResponseWriter, r *http.Request) {
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	source := r.PathValue("source")
	if err := routing.ValidateExternalEphemeralSourceName(source); err != nil {
		writeEphemeralError(w, err)
		return
	}
	withdrawn, err := rib.UnregisterSource(source)
	if err != nil {
		writeEphemeralError(w, err)
		return
	}
	writeOK(w, map[string]any{
		"status":    "ok",
		"source":    source,
		"withdrawn": withdrawn,
	})
}

func (s *Server) ephemeralRoutesUpsertHandler(w http.ResponseWriter, r *http.Request) {
	s.ephemeralRoutesApply(w, r, false)
}

func (s *Server) ephemeralRoutesSyncHandler(w http.ResponseWriter, r *http.Request) {
	s.ephemeralRoutesApply(w, r, true)
}

func (s *Server) ephemeralRoutesApply(w http.ResponseWriter, r *http.Request, syncAll bool) {
	var req EphemeralRoutesRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	source := r.PathValue("source")
	if err := routing.ValidateExternalEphemeralSourceName(source); err != nil {
		writeEphemeralError(w, err)
		return
	}
	routes, err := parseEphemeralRouteSpecs(req.Routes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var sum routing.EphemeralApplySummary
	if syncAll {
		sum, err = rib.SyncRoutes(source, routes)
	} else {
		sum, err = rib.UpsertRoutes(source, routes)
	}
	if err != nil {
		writeEphemeralError(w, err)
		return
	}
	writeOK(w, EphemeralApplyResult{
		Source:     sum.Source,
		Installed:  sum.Installed,
		Withdrawn:  sum.Withdrawn,
		RouteCount: sum.RouteCount,
		ExpiresAt:  sum.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) ephemeralRouteDeleteHandler(w http.ResponseWriter, r *http.Request) {
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	source := r.PathValue("source")
	if err := routing.ValidateExternalEphemeralSourceName(source); err != nil {
		writeEphemeralError(w, err)
		return
	}
	table := r.URL.Query().Get("table")
	rawPrefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
	if rawPrefix == "" {
		writeError(w, http.StatusBadRequest, "missing prefix query parameter")
		return
	}
	pfx, err := netip.ParsePrefix(rawPrefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid prefix %q: %v", rawPrefix, err))
		return
	}
	if err := rib.DeleteRoute(source, table, pfx); err != nil {
		writeEphemeralError(w, err)
		return
	}
	writeOK(w, map[string]string{"status": "ok"})
}

func (s *Server) ephemeralRoutesListHandler(w http.ResponseWriter, r *http.Request) {
	rib := s.ephemeralRIBStore()
	if rib == nil {
		writeError(w, http.StatusServiceUnavailable, "ephemeral RIB not available")
		return
	}
	table := r.URL.Query().Get("table")
	activeOnly := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("active_only")), "true")
	var cands []routing.EphemeralRouteCandidate
	if activeOnly {
		cands = rib.ActiveRoutes(table)
	} else {
		cands = rib.Routes(table)
	}
	out := make([]EphemeralRouteView, 0, len(cands))
	for _, c := range cands {
		out = append(out, toEphemeralRouteView(c))
	}
	writeOK(w, out)
}
