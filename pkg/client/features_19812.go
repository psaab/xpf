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
	"sync"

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

// CaptureStats carries terminal completion metadata parsed from HTTP trailers
// emitted by POST /api/v1/capture after the body reaches EOF (#20611).
// TrailersPresent is false for legacy servers that omit X-XPF-Capture-* trailers.
type CaptureStats struct {
	Status          string
	Captured        uint64
	Dropped         uint64
	Error           string
	TrailersPresent bool
}

// CaptureResult holds the buffered capture payload, response Content-Type, and
// terminal completion stats parsed from HTTP trailers (#20611).
type CaptureResult struct {
	Data        []byte
	ContentType string
	Stats       CaptureStats
}

// CaptureTerminalError is returned when a capture stream terminates with a
// non-complete HTTP trailer status (e.g. "aborted" or "cancelled"), missing
// announced status trailer, or malformed trailer metadata (#20611).
type CaptureTerminalError struct {
	Status          string
	Message         string
	Captured        uint64
	Dropped         uint64
	TrailersPresent bool
}

func (e *CaptureTerminalError) Error() string {
	status := e.Status
	if status == "" {
		status = "unknown"
	}
	if e.Message != "" {
		return fmt.Sprintf("capture %s (captured=%d dropped=%d): %s", status, e.Captured, e.Dropped, e.Message)
	}
	return fmt.Sprintf("capture %s (captured=%d dropped=%d)", status, e.Captured, e.Dropped)
}

// CaptureReader wraps a capture HTTP response body so completion trailers
// (X-XPF-Capture-Status/Captured/Dropped/Error) are retained and validated once
// the stream reaches EOF (#20611). It implements io.ReadCloser.
type CaptureReader struct {
	resp        *http.Response
	contentType string

	mu        sync.Mutex
	finalized bool
	stats     CaptureStats
	termErr   error
}

// ContentType returns the capture response MIME Content-Type.
func (r *CaptureReader) ContentType() string {
	if r == nil {
		return ""
	}
	return r.contentType
}

// Stats returns the parsed capture completion trailers. It is populated once
// Read reaches EOF (or a terminal trailer error).
func (r *CaptureReader) Stats() CaptureStats {
	if r == nil {
		return CaptureStats{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// CaptureStatsFromReader extracts parsed completion stats from a reader
// returned by CaptureStream.
func CaptureStatsFromReader(rc io.ReadCloser) (CaptureStats, bool) {
	cr, ok := rc.(*CaptureReader)
	if !ok || cr == nil {
		return CaptureStats{}, false
	}
	return cr.Stats(), true
}

func (r *CaptureReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.finalized {
		err := r.termErr
		r.mu.Unlock()
		return 0, err
	}
	r.mu.Unlock()

	n, err := r.resp.Body.Read(p)
	if err == io.EOF {
		termErr := r.finalize()
		return n, termErr
	}
	return n, err
}

func (r *CaptureReader) Close() error {
	if r == nil || r.resp == nil || r.resp.Body == nil {
		return nil
	}
	return r.resp.Body.Close()
}

func captureTrailerLookup(resp *http.Response, key string) (val string, present bool, announced bool) {
	canon := http.CanonicalHeaderKey(key)
	if resp.Trailer != nil {
		if _, ok := resp.Trailer[canon]; ok {
			announced = true
		}
		if v := strings.TrimSpace(resp.Trailer.Get(key)); v != "" {
			return v, true, announced
		}
	}
	if resp.Header != nil {
		if v := strings.TrimSpace(resp.Header.Get(key)); v != "" {
			return v, true, announced
		}
	}
	return "", false, announced
}

func (r *CaptureReader) finalize() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return r.termErr
	}
	r.finalized = true

	statusRaw, statusPres, statusAnn := captureTrailerLookup(r.resp, api.CaptureTrailerStatus)
	capRaw, capPres, capAnn := captureTrailerLookup(r.resp, api.CaptureTrailerCaptured)
	dropRaw, dropPres, dropAnn := captureTrailerLookup(r.resp, api.CaptureTrailerDropped)
	errRaw, errPres, errAnn := captureTrailerLookup(r.resp, api.CaptureTrailerError)

	announced := statusAnn || capAnn || dropAnn || errAnn
	anyValue := statusPres || capPres || dropPres || errPres
	if !announced && !anyValue {
		r.stats = CaptureStats{TrailersPresent: false}
		r.termErr = io.EOF
		return r.termErr
	}

	status := strings.ToLower(statusRaw)
	stats := CaptureStats{
		Status:          status,
		Error:           errRaw,
		TrailersPresent: true,
	}

	var parseErrs []string
	if capPres {
		v, err := strconv.ParseUint(capRaw, 10, 64)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Sprintf("invalid %s=%q", api.CaptureTrailerCaptured, capRaw))
		} else {
			stats.Captured = v
		}
	}
	if dropPres {
		v, err := strconv.ParseUint(dropRaw, 10, 64)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Sprintf("invalid %s=%q", api.CaptureTrailerDropped, dropRaw))
		} else {
			stats.Dropped = v
		}
	}
	r.stats = stats

	if len(parseErrs) > 0 {
		msg := strings.Join(parseErrs, "; ")
		if errRaw != "" {
			msg = errRaw + " (" + msg + ")"
		}
		r.termErr = &CaptureTerminalError{
			Status:          status,
			Message:         msg,
			Captured:        stats.Captured,
			Dropped:         stats.Dropped,
			TrailersPresent: true,
		}
		return r.termErr
	}
	if status == "" {
		msg := errRaw
		if msg == "" {
			msg = "missing terminal capture status trailer"
		}
		r.termErr = &CaptureTerminalError{
			Status:          "incomplete",
			Message:         msg,
			Captured:        stats.Captured,
			Dropped:         stats.Dropped,
			TrailersPresent: true,
		}
		return r.termErr
	}
	if status != "complete" || errRaw != "" {
		r.termErr = &CaptureTerminalError{
			Status:          status,
			Message:         errRaw,
			Captured:        stats.Captured,
			Dropped:         stats.Dropped,
			TrailersPresent: true,
		}
		return r.termErr
	}
	r.termErr = io.EOF
	return r.termErr
}

// CaptureStream starts an in-dataplane AF_XDP capture and returns a terminal-aware
// *CaptureReader (as io.ReadCloser) and response Content-Type. On EOF the reader
// validates HTTP completion trailers so mid-stream classic-PCAP/PCAPNG aborts
// surface as *CaptureTerminalError and captured/dropped counts are accessible via
// (*CaptureReader).Stats() / CaptureStatsFromReader (#20611). Caller must close
// the returned ReadCloser.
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
	ct := resp.Header.Get("Content-Type")
	return &CaptureReader{resp: resp, contentType: ct}, ct, nil
}

// CaptureWithStats runs a bounded AF_XDP packet capture and returns the full
// PCAPNG/PCAP payload bytes, Content-Type, and parsed completion trailer stats
// (captured/dropped counts and trailer presence, #20611).
func (c *Client) CaptureWithStats(ctx context.Context, req CaptureRequest) (CaptureResult, error) {
	rc, ct, err := c.CaptureStream(ctx, req)
	if err != nil {
		return CaptureResult{}, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxResponseBytes+1))
	stats, _ := CaptureStatsFromReader(rc)
	if err != nil {
		return CaptureResult{ContentType: ct, Stats: stats}, err
	}
	if len(raw) > maxResponseBytes {
		return CaptureResult{ContentType: ct, Stats: stats}, fmt.Errorf("capture stream exceeds %d MiB limit", maxResponseBytes>>20)
	}
	return CaptureResult{Data: raw, ContentType: ct, Stats: stats}, nil
}

// Capture runs a bounded AF_XDP packet capture and returns the full PCAPNG/PCAP payload bytes
// and Content-Type. Mid-stream aborts reported via HTTP completion trailers return
// *CaptureTerminalError (#20611).
func (c *Client) Capture(ctx context.Context, req CaptureRequest) ([]byte, string, error) {
	res, err := c.CaptureWithStats(ctx, req)
	if err != nil {
		return nil, res.ContentType, err
	}
	return res.Data, res.ContentType, nil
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

const maxRatesPages = 256

// Rates fetches rolling interface and aggregate throughput rate history (e.g. window "10m" or "24h").
// It requests bounded per-interface pages and stitches continuation pages so full 24h
// all-interface histories (up to MaxRateInterfaces × RateMinuteSamples) stay within
// the generic 64 MiB per-response body guard (#20722).
func (c *Client) Rates(ctx context.Context, window, iface string) (api.RatesResponse, error) {
	var (
		combined   api.RatesResponse
		pageToken  string
		seenTokens = make(map[string]struct{})
		unavailSet = make(map[string]struct{})
	)
	for pageNum := 0; pageNum < maxRatesPages; pageNum++ {
		q := url.Values{}
		if w := strings.TrimSpace(window); w != "" {
			q.Set("window", w)
		}
		if f := strings.TrimSpace(iface); f != "" {
			q.Set("interface", f)
		}
		q.Set("page_size", strconv.Itoa(api.MaxRatesPageSize))
		if pageToken != "" {
			q.Set("page_token", pageToken)
		}
		path := "/api/v1/rates?" + q.Encode()

		var page api.RatesResponse
		if _, err := c.do(ctx, http.MethodGet, path, nil, &page); err != nil {
			return api.RatesResponse{}, err
		}
		if pageNum == 0 {
			combined = page
			if combined.Interfaces == nil && page.Interfaces != nil {
				combined.Interfaces = make(map[string][]api.RateSample, len(page.Interfaces))
			}
			for _, u := range page.UnavailableInterfaces {
				unavailSet[u] = struct{}{}
			}
		} else {
			if len(page.Interfaces) > 0 {
				if combined.Interfaces == nil {
					combined.Interfaces = make(map[string][]api.RateSample, len(page.Interfaces))
				}
				for name, series := range page.Interfaces {
					combined.Interfaces[name] = series
				}
			}
			for _, u := range page.UnavailableInterfaces {
				if _, ok := unavailSet[u]; !ok {
					unavailSet[u] = struct{}{}
					combined.UnavailableInterfaces = append(combined.UnavailableInterfaces, u)
				}
			}
			if page.PartialTotal {
				combined.PartialTotal = true
			}
			if page.OmittedInterfaces > combined.OmittedInterfaces {
				combined.OmittedInterfaces = page.OmittedInterfaces
			}
		}

		if page.NextPageToken == "" {
			combined.PageSize = 0
			combined.NextPageToken = ""
			return combined, nil
		}
		if _, dup := seenTokens[page.NextPageToken]; dup {
			return api.RatesResponse{}, fmt.Errorf("rates pagination loop: duplicate page_token %q", page.NextPageToken)
		}
		seenTokens[page.NextPageToken] = struct{}{}
		pageToken = page.NextPageToken
	}
	return api.RatesResponse{}, fmt.Errorf("rates pagination exceeded %d pages", maxRatesPages)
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
