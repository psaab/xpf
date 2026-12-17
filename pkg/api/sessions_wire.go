package api

import (
	"encoding/json"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// MarshalJSON omits "total" in cursor pagination mode (PageSize > 0), where
// no full-table census is performed, while preserving explicit numeric
// "total": 0 in offset mode (#20674).
func (r SessionListResponse) MarshalJSON() ([]byte, error) {
	if r.PageSize > 0 {
		type cursorSessionListResponse struct {
			TotalApproximate bool                 `json:"total_approximate,omitempty"`
			Limit            int                  `json:"limit"`
			Offset           int                  `json:"offset"`
			PageSize         int                  `json:"page_size,omitempty"`
			NextPageToken    string               `json:"next_page_token,omitempty"`
			Sessions         []SessionEntry       `json:"sessions"`
			NodeID           int                  `json:"node_id"`
			Peer             *SessionListResponse `json:"peer,omitempty"`
			PeerStatus       string               `json:"peer_status,omitempty"`
			PeerError        string               `json:"peer_error,omitempty"`
		}
		return json.Marshal(cursorSessionListResponse{
			TotalApproximate: r.TotalApproximate,
			Limit:            r.Limit,
			Offset:           r.Offset,
			PageSize:         r.PageSize,
			NextPageToken:    r.NextPageToken,
			Sessions:         r.Sessions,
			NodeID:           r.NodeID,
			Peer:             r.Peer,
			PeerStatus:       r.PeerStatus,
			PeerError:        r.PeerError,
		})
	}
	type offsetSessionListResponse SessionListResponse
	return json.Marshal(offsetSessionListResponse(r))
}

// resolveRESTSessionApp resolves Application, AppID, and ApplicationCategory
// using the same semantics and memoization as gRPC stampSessionAppFields
// (#20368, #20678).
func resolveRESTSessionApp(view sessionView, proto uint8, srcPort, dstPort uint16, appID config.AssignedAppID) (name string, id uint32, category string) {
	id = uint32(appID)
	name = appid.ResolveSessionNameWithIndex(view.appNames, view.cfg, view.appFallback, proto, srcPort, dstPort, appID)
	if appID == 0 {
		return name, 0, ""
	}
	if view.appCategories != nil {
		if cat, cached := view.appCategories[appID]; cached {
			return name, id, cat
		}
	}
	cat := appid.CategoryForApp(view.cfg, name, appID)
	if view.appCategories != nil {
		view.appCategories[appID] = cat
	}
	return name, id, cat
}

// sessionListFromPB maps a protobuf session-list response (the peer node's
// view) onto the REST SessionListResponse shape (#3423 M5).
func sessionListFromPB(p *pb.GetSessionsResponse) *SessionListResponse {
	out := &SessionListResponse{
		Total:         int(p.GetTotal()),
		Limit:         int(p.GetLimit()),
		Offset:        int(p.GetOffset()),
		NextPageToken: p.GetNextPageToken(),
		NodeID:        int(p.GetNodeId()),
		Sessions:      make([]SessionEntry, 0, len(p.GetSessions())),
	}
	for _, e := range p.GetSessions() {
		out.Sessions = append(out.Sessions, sessionEntryFromPB(e))
	}
	return out
}

// sessionEntryFromPB maps one protobuf SessionEntry onto the REST shape,
// preserving AppId and ApplicationCategory alongside Application (#20678).
func sessionEntryFromPB(e *pb.SessionEntry) SessionEntry {
	return SessionEntry{
		SrcAddr:             e.GetSrcAddr(),
		DstAddr:             e.GetDstAddr(),
		SrcPort:             uint16(e.GetSrcPort()),
		DstPort:             uint16(e.GetDstPort()),
		Protocol:            e.GetProtocol(),
		State:               e.GetState(),
		PolicyID:            e.GetPolicyId(),
		PolicyName:          e.GetPolicyName(),
		IngressZoneName:     e.GetIngressZoneName(),
		EgressZoneName:      e.GetEgressZoneName(),
		InZone:              uint16(e.GetIngressZone()),
		OutZone:             uint16(e.GetEgressZone()),
		IngressInterface:    e.GetIngressInterface(),
		EgressInterface:     e.GetEgressInterface(),
		Application:         e.GetApplication(),
		AppID:               e.GetAppId(),
		ApplicationCategory: e.GetApplicationCategory(),
		FwdPackets:          e.GetFwdPackets(),
		FwdBytes:            e.GetFwdBytes(),
		RevPackets:          e.GetRevPackets(),
		RevBytes:            e.GetRevBytes(),
		NAT:                 e.GetNat(),
		NATSrcAddr:          e.GetNatSrcAddr(),
		NATSrcPort:          uint16(e.GetNatSrcPort()),
		NATDstAddr:          e.GetNatDstAddr(),
		NATDstPort:          uint16(e.GetNatDstPort()),
		Age:                 e.GetAgeSeconds(),
		Idle:                e.GetIdleSeconds(),
		Timeout:             e.GetTimeoutSeconds(),
		SessionID:           e.GetSessionId(),
		HAActive:            e.GetHaActive(),
		HAState:             e.GetHaState(),
		Origin:              e.GetOrigin(),
	}
}
