package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/psaab/xpf/pkg/argforms"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type apiBridgeDataplaneProvider19575 interface {
	ReadBridgeMACTable(bdFilter string) ([]dpuserspace.L2MacEntryStatus, error)
	ReadBridgeDomains(bdFilter string) ([]dpuserspace.L2BridgeDomainStatus, error)
}

// BridgeDomainsStateResponse is the JSON payload for GET /api/v1/state/bridge-domains (#19575).
type BridgeDomainsStateResponse struct {
	BridgeDomains []dpuserspace.L2BridgeDomainStatus `json:"bridge_domains"`
	MACTable      []dpuserspace.L2MacEntryStatus     `json:"mac_table"`
	Stats         *dpuserspace.L2StatsStatus         `json:"stats,omitempty"`
}

func (s *Server) bridgeDomainsHandler(w http.ResponseWriter, r *http.Request) {
	bdFilter := strings.TrimSpace(r.URL.Query().Get("name"))
	if bdFilter == "" {
		bdFilter = strings.TrimSpace(r.URL.Query().Get("bridge-domain"))
	}
	if bdFilter != "" && !argforms.IsSingleBridgeDomainToken(bdFilter) {
		writeError(w, http.StatusBadRequest, "invalid bridge-domain filter")
		return
	}

	var domains []dpuserspace.L2BridgeDomainStatus
	var macs []dpuserspace.L2MacEntryStatus
	if p, ok := s.dpProbe().(apiBridgeDataplaneProvider19575); ok {
		gotDomains, err := p.ReadBridgeDomains(bdFilter)
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				writeError(w, http.StatusBadGateway, "read bridge domains: "+err.Error())
				return
			}
		} else {
			domains = gotDomains
		}
		gotMacs, err := p.ReadBridgeMACTable(bdFilter)
		if err != nil {
			if !errors.Is(err, dpuserspace.ErrUserspaceHelperNotRunning) {
				writeError(w, http.StatusBadGateway, "read bridge mac table: "+err.Error())
				return
			}
		} else {
			macs = gotMacs
		}
	}
	if len(domains) == 0 && s.store != nil {
		if cfg := s.store.ActiveConfig(); cfg != nil && len(cfg.BridgeDomains) > 0 {
			domains = dpuserspace.BuildConfigFallbackBridgeDomains(cfg, bdFilter)
		}
	}
	if domains == nil {
		domains = []dpuserspace.L2BridgeDomainStatus{}
	}
	if macs == nil {
		macs = []dpuserspace.L2MacEntryStatus{}
	}

	var stats *dpuserspace.L2StatsStatus
	if sp, ok := s.dpProbe().(interface {
		Status() (dpuserspace.ProcessStatus, error)
	}); ok {
		if st, err := sp.Status(); err == nil && st.L2Stats != nil {
			stats = st.L2Stats
		}
	}

	writeOK(w, BridgeDomainsStateResponse{
		BridgeDomains: domains,
		MACTable:      macs,
		Stats:         stats,
	})
}
