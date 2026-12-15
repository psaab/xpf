package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/bmp"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/lb"
)

// LBSyncBackendsResult reports the response from syncing health-agent backends for one VIP.
type LBSyncBackendsResult struct {
	VIP      string `json:"vip"`
	Backends int    `json:"backends"`
}

// ForwardingMemberAdminResult reports the response from updating a forwarding-group member's admin/health state.
type ForwardingMemberAdminResult struct {
	Status string `json:"status"`
	Group  string `json:"group"`
	Member string `json:"member"`
}

// CaptureRequest configures an in-dataplane AF_XDP packet capture stream via POST /api/v1/capture.
type CaptureRequest struct {
	Interface          string `json:"interface,omitempty"`
	Direction          string `json:"direction,omitempty"`
	Snaplen            uint16 `json:"snaplen,omitempty"`
	Count              *int   `json:"count,omitempty"`
	Timeout            *int   `json:"timeout,omitempty"`
	Format             string `json:"format,omitempty"`
	Protocol           string `json:"protocol,omitempty"`
	Host               string `json:"host,omitempty"`
	SrcPrefix          string `json:"src,omitempty"`
	DstPrefix          string `json:"dst,omitempty"`
	Port               uint16 `json:"port,omitempty"`
	SrcPort            uint16 `json:"src_port,omitempty"`
	DstPort            uint16 `json:"dst_port,omitempty"`
	AllowHostInterface bool   `json:"allow_host_interface,omitempty"`
}

// TraceRequest arms or stops per-packet dataplane stage tracing via POST /api/v1/trace.
type TraceRequest struct {
	Action      string `json:"action,omitempty"`
	Interface   string `json:"interface,omitempty"`
	Zone        string `json:"zone,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	SrcPrefix   string `json:"src_prefix,omitempty"`
	DstPrefix   string `json:"dst_prefix,omitempty"`
	SrcPort     uint16 `json:"src_port,omitempty"`
	DstPort     uint16 `json:"dst_port,omitempty"`
	MaxPackets  uint32 `json:"max_packets,omitempty"`
	TimeoutSecs uint64 `json:"timeout_secs,omitempty"`
}

// ProfileRequest controls dataplane per-stage cycle profiling via POST /api/v1/dataplane/profile.
type ProfileRequest struct {
	Action      string `json:"action,omitempty"`
	Stride      uint32 `json:"stride,omitempty"`
	TimeoutSecs uint64 `json:"timeout_secs,omitempty"`
	Reset       bool   `json:"reset,omitempty"`
}

// FlowExportTestResponse wraps per-collector results from POST /api/v1/flows/export/test.
type FlowExportTestResponse struct {
	Results []flowexport.TestExportResult `json:"results"`
	Message string                        `json:"message,omitempty"`
}

// CNIEphemeralSummary aggregates CNI / ephemeral RIB sources, routes, and NAT pool port utilization.
type CNIEphemeralSummary struct {
	Sources  []api.EphemeralSourceInfo `json:"sources"`
	Routes   []api.EphemeralRouteView  `json:"routes"`
	NATPools []api.NATPoolStatsInfo    `json:"nat_pools"`
}

// LBState fetches configured load-balancer VIPs, effective backends, and dataplane counters.
func (c *Client) LBState(ctx context.Context) (lb.StateSnapshot, error) {
	var out lb.StateSnapshot
	_, err := c.do(ctx, http.MethodGet, "/api/v1/state/lb", nil, &out)
	return out, err
}

// LBAgents lists registered external load-balancer health agents and lease expiries.
func (c *Client) LBAgents(ctx context.Context) ([]lb.AgentInfo, error) {
	var out []lb.AgentInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/state/lb/agents", nil, &out)
	return out, err
}

// RegisterLBAgent registers or refreshes a load-balancer health agent lease.
func (c *Client) RegisterLBAgent(ctx context.Context, name string, ttlSeconds int) error {
	body := map[string]int{}
	if ttlSeconds > 0 {
		body["ttl_seconds"] = ttlSeconds
	}
	_, err := c.do(ctx, http.MethodPut, "/api/v1/lb/agents/"+url.PathEscape(name), body, nil)
	return err
}

// UnregisterLBAgent withdraws a load-balancer health agent and all its synced backends.
func (c *Client) UnregisterLBAgent(ctx context.Context, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/lb/agents/"+url.PathEscape(name), nil, nil)
	return err
}

// SyncLBBackends replaces one health agent's live backend set for a VIP.
func (c *Client) SyncLBBackends(ctx context.Context, agent, vip string, backends []lb.BackendInput) (LBSyncBackendsResult, error) {
	var out LBSyncBackendsResult
	if backends == nil {
		backends = []lb.BackendInput{}
	}
	path := "/api/v1/lb/agents/" + url.PathEscape(agent) + "/vips/" + url.PathEscape(vip) + "/backends:sync"
	_, err := c.do(ctx, http.MethodPost, path, map[string]any{"backends": backends}, &out)
	return out, err
}

// BMPState fetches RFC 7854 BMP receiver status, monitored peers, and optional provenance rows.
func (c *Client) BMPState(ctx context.Context, includeProvenance bool, limit int) (bmp.StatusSnapshot, error) {
	var out bmp.StatusSnapshot
	q := url.Values{}
	if includeProvenance {
		q.Set("provenance", "true")
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/v1/state/bmp"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	_, err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// ForwardingState fetches intent-based weighted forwarding groups, policies, and counters.
func (c *Client) ForwardingState(ctx context.Context) (forwarding.StateSnapshot, error) {
	var out forwarding.StateSnapshot
	_, err := c.do(ctx, http.MethodGet, "/api/v1/state/forwarding", nil, &out)
	return out, err
}

// SetForwardingMemberAdmin updates admin state (enabled/drain/disabled) or health (degraded/healthy)
// on a forwarding-group member.
func (c *Client) SetForwardingMemberAdmin(ctx context.Context, group, member string, req api.ForwardingAdminRequest) (ForwardingMemberAdminResult, error) {
	var out ForwardingMemberAdminResult
	path := "/api/v1/forwarding/groups/" + url.PathEscape(group) + "/members/" + url.PathEscape(member) + "/admin"
	_, err := c.do(ctx, http.MethodPut, path, req, &out)
	return out, err
}

// ClearForwardingMemberAdmin resets runtime admin/health overrides on a forwarding-group member.
func (c *Client) ClearForwardingMemberAdmin(ctx context.Context, group, member string) (ForwardingMemberAdminResult, error) {
	var out ForwardingMemberAdminResult
	path := "/api/v1/forwarding/groups/" + url.PathEscape(group) + "/members/" + url.PathEscape(member) + "/admin"
	_, err := c.do(ctx, http.MethodDelete, path, nil, &out)
	return out, err
}

// ExplainForwarding runs a read-only forwarding-group policy decision trace for a 5-tuple.
func (c *Client) ExplainForwarding(ctx context.Context, req api.ForwardingExplainRequest) (forwarding.ExplainResult, error) {
	var out forwarding.ExplainResult
	_, err := c.do(ctx, http.MethodPost, "/api/v1/forwarding/explain", req, &out)
	return out, err
}

// BridgeDomains fetches L2 bridge-domain, VXLAN/EVPN, and MAC table state.
func (c *Client) BridgeDomains(ctx context.Context, nameFilter string) (api.BridgeDomainsStateResponse, error) {
	var out api.BridgeDomainsStateResponse
	path := "/api/v1/state/bridge-domains"
	if trimmed := strings.TrimSpace(nameFilter); trimmed != "" {
		path += "?name=" + url.QueryEscape(trimmed)
	}
	_, err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// CaptureStream starts an in-dataplane AF_XDP capture and returns the raw PCAPNG/PCAP
// stream and response Content-Type. Caller must close the returned ReadCloser.
func (c *Client) CaptureStream(ctx context.Context, req CaptureRequest) (io.ReadCloser, string, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, "", fmt.Errorf("marshal capture request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/capture", bytes.NewReader(payload))
	if err != nil {
		return nil, "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	c.applyAuthHeaders(httpReq)

	// Streaming capture can legitimately exceed the default 30s unary HTTP
	// client timeout; honor ctx cancellation/deadline instead (matching openSSE).
	streamClient := *c.httpClient
	streamClient.Timeout = 0

	resp, err := streamClient.Do(httpReq)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var env rawResponseEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error != "" {
			return nil, "", &APIError{Status: resp.StatusCode, Message: env.Error, RawData: env.Data}
		}
		return nil, "", &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	return resp.Body, resp.Header.Get("Content-Type"), nil
}

// Capture runs a bounded AF_XDP packet capture and returns the full PCAPNG/PCAP payload bytes
// and Content-Type.
func (c *Client) Capture(ctx context.Context, req CaptureRequest) ([]byte, string, error) {
	rc, ct, err := c.CaptureStream(ctx, req)
	if err != nil {
		return nil, "", err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxResponseBytes+1))
	if err != nil {
		return nil, ct, err
	}
	if len(raw) > maxResponseBytes {
		return nil, ct, fmt.Errorf("capture stream exceeds %d MiB limit", maxResponseBytes>>20)
	}
	return raw, ct, nil
}

// TraceStatus fetches the current dataplane per-packet stage trace state and records.
func (c *Client) TraceStatus(ctx context.Context) (dpuserspace.TraceControlResponse, error) {
	var out dpuserspace.TraceControlResponse
	_, err := c.do(ctx, http.MethodGet, "/api/v1/trace", nil, &out)
	return out, err
}

// ControlTrace arms ("start") or disarms ("stop") per-packet dataplane stage tracing.
func (c *Client) ControlTrace(ctx context.Context, req TraceRequest) (dpuserspace.TraceControlResponse, error) {
	var out dpuserspace.TraceControlResponse
	_, err := c.do(ctx, http.MethodPost, "/api/v1/trace", req, &out)
	return out, err
}

// ProfileStatus fetches dataplane per-stage cycle profiler counters.
func (c *Client) ProfileStatus(ctx context.Context) (dpuserspace.ProfileControlResponse, error) {
	var out dpuserspace.ProfileControlResponse
	_, err := c.do(ctx, http.MethodGet, "/api/v1/dataplane/profile", nil, &out)
	return out, err
}

// ControlProfile starts, stops, or resets dataplane per-stage cycle profiling.
func (c *Client) ControlProfile(ctx context.Context, req ProfileRequest) (dpuserspace.ProfileControlResponse, error) {
	var out dpuserspace.ProfileControlResponse
	_, err := c.do(ctx, http.MethodPost, "/api/v1/dataplane/profile", req, &out)
	return out, err
}

// Rates fetches rolling interface and aggregate throughput rate history (e.g. window "10m" or "24h").
func (c *Client) Rates(ctx context.Context, window, iface string) (api.RatesResponse, error) {
	var out api.RatesResponse
	q := url.Values{}
	if strings.TrimSpace(window) != "" {
		q.Set("window", strings.TrimSpace(window))
	}
	if strings.TrimSpace(iface) != "" {
		q.Set("interface", strings.TrimSpace(iface))
	}
	path := "/api/v1/rates"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	_, err := c.do(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// NATPoolStats fetches source NAT pool ephemeral port occupancy and utilization.
func (c *Client) NATPoolStats(ctx context.Context) ([]api.NATPoolStatsInfo, error) {
	var out []api.NATPoolStatsInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/security/nat/pools", nil, &out)
	return out, err
}

// NATRuleStats fetches NAT rule hit counters.
func (c *Client) NATRuleStats(ctx context.Context) ([]api.NATRuleStatsInfo, error) {
	var out []api.NATRuleStatsInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/security/nat/rules", nil, &out)
	return out, err
}

// FlowExporters fetches live IPFIX / NetFlow v9 collector health status.
func (c *Client) FlowExporters(ctx context.Context) ([]flowexport.ExporterCollectorHealth, error) {
	var env struct {
		Collectors []flowexport.ExporterCollectorHealth `json:"collectors"`
	}
	_, err := c.do(ctx, http.MethodGet, "/api/v1/services/flow-exporters", nil, &env)
	return env.Collectors, err
}

// TestFlowExport triggers a synthetic test record send across configured flow collectors.
func (c *Client) TestFlowExport(ctx context.Context) (FlowExportTestResponse, error) {
	var out FlowExportTestResponse
	_, err := c.do(ctx, http.MethodPost, "/api/v1/flows/export/test", nil, &out)
	return out, err
}

// SystemBuffers fetches userspace dataplane UMEM / ring buffer utilization rows.
func (c *Client) SystemBuffers(ctx context.Context) ([]api.BufferInfo, error) {
	var out []api.BufferInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/system/buffers", nil, &out)
	return out, err
}

// CNIEphemeralSummary fetches a combined view of ephemeral RIB sources, ephemeral routes,
// and NAT pool ephemeral-port occupancy.
func (c *Client) CNIEphemeralSummary(ctx context.Context, table string) (CNIEphemeralSummary, error) {
	sources, err := c.ListEphemeralSources(ctx)
	if err != nil {
		return CNIEphemeralSummary{}, err
	}
	routes, err := c.ListEphemeralRoutes(ctx, table, false)
	if err != nil {
		return CNIEphemeralSummary{}, err
	}
	pools, err := c.NATPoolStats(ctx)
	if err != nil {
		return CNIEphemeralSummary{}, err
	}
	return CNIEphemeralSummary{
		Sources:  sources,
		Routes:   routes,
		NATPools: pools,
	}, nil
}
