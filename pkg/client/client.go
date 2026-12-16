// Package client provides a typed, zero-heavy-dependency Go REST SDK for the
// xpf management API.
//
// It wraps:
//   - Configuration CRUD with RFC 9110 strong ETag / If-Match (HTTP 412)
//     optimistic concurrency and restart-impact diff planning
//   - Operational state inspection (status, global stats, interfaces, zones,
//     policies, routes, session summaries)
//   - Ephemeral RIB lease management (source registration, route upsert/sync,
//     withdrawal, and listing)
//   - Server-Sent Events (SSE) event and log streaming
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/api"
)

const (
	// ConfigSessionHeader carries the server-issued REST configuration session
	// token returned by EnterConfig.
	ConfigSessionHeader = "X-Config-Session"

	maxResponseBytes = 64 << 20 // 64 MiB
)

// Client is a typed HTTP/HTTPS/Unix-socket REST client for one xpf daemon.
// Client is safe for concurrent use by multiple goroutines.
type Client struct {
	baseURL       string
	httpClient    *http.Client
	apiKey        string
	bearerToken   string
	basicUser     string
	basicPass     string
	sessionMu     sync.RWMutex
	configSession string
	sessionRev    uint64
}

// Option configures New or NewUnix.
type Option func(*Client)

// canonicalRedirectOrigin normalizes a URL's scheme and host:port (applying
// standard default ports for http/https) for strict same-origin redirect checks
// (#20419).
func canonicalRedirectOrigin(u *url.URL) (scheme, hostPort string) {
	if u == nil {
		return "", ""
	}
	scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port != "" {
		return scheme, net.JoinHostPort(host, port)
	}
	return scheme, host
}

// defaultCheckRedirect enforces a same-origin redirect policy so SDK
// credentials (X-API-Key, X-Config-Session, Authorization) and replayable
// 307/308 JSON request bodies are never sent to a different host, port, or
// scheme (including HTTPS-to-HTTP downgrades) (#20419).
func defaultCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 {
		return nil
	}
	origScheme, origHost := canonicalRedirectOrigin(via[0].URL)
	nextScheme, nextHost := canonicalRedirectOrigin(req.URL)
	if origScheme != nextScheme || origHost != nextHost {
		req.Header.Del("X-API-Key")
		req.Header.Del(ConfigSessionHeader)
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		return fmt.Errorf("client: refusing cross-origin redirect from %s://%s to %s://%s",
			origScheme, origHost, nextScheme, nextHost)
	}
	return nil
}

// WithHTTPClient overrides the underlying *http.Client (useful for custom TLS
// roots or httptest servers) without mutating the caller-provided client.
// If hc.CheckRedirect is nil, the SDK installs its default same-origin
// redirect policy so credentials and bodies cannot leak across origins
// (#20419). When combined with NewUnix, the Unix domain socket dialer is
// preserved on a cloned client/transport and non-*http.Transport RoundTrippers
// fail closed so traffic can never escape to TCP host "xpf:80" (#20390).
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			cloned := *hc
			if cloned.CheckRedirect == nil {
				cloned.CheckRedirect = defaultCheckRedirect
			}
			c.httpClient = &cloned
		}
	}
}

// WithTimeout sets the request timeout on the client's HTTP client without
// mutating a caller-provided *http.Client.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if c.httpClient == nil {
			c.httpClient = &http.Client{Timeout: d, CheckRedirect: defaultCheckRedirect}
			return
		}
		cloned := *c.httpClient
		cloned.Timeout = d
		c.httpClient = &cloned
	}
}

// WithAPIKey authenticates requests using the X-API-Key header.
func WithAPIKey(key string) Option {
	return func(c *Client) { c.apiKey = key }
}

// WithBearerToken authenticates requests using Authorization: Bearer <token>.
func WithBearerToken(token string) Option {
	return func(c *Client) { c.bearerToken = token }
}

// WithBasicAuth authenticates requests using HTTP Basic authentication.
func WithBasicAuth(username, password string) Option {
	return func(c *Client) {
		c.basicUser = username
		c.basicPass = password
	}
}

// WithConfigSession pre-populates the client's X-Config-Session header token.
func WithConfigSession(sessionID string) Option {
	return func(c *Client) { c.configSession = sessionID }
}

// New constructs a Client targeting baseURL (e.g. "https://127.0.0.1:8443" or
// "http://127.0.0.1:8080").
func New(baseURL string, opts ...Option) *Client {
	c := &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: defaultCheckRedirect,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// unixRejectTransport fails closed when a caller passes an opaque custom
// http.RoundTripper to NewUnix via WithHTTPClient (#20390). An arbitrary
// RoundTripper cannot have its underlying dialer pinned to the Unix socket and
// could otherwise route credentials and bodies over TCP to "http://xpf".
type unixRejectTransport struct{}

func (unixRejectTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("client.NewUnix: custom non-*http.Transport RoundTripper cannot enforce Unix socket routing")
}

// NewUnix constructs a Client talking HTTP over a local Unix domain socket.
// Options such as WithHTTPClient and WithTimeout are applied onto a cloned
// http.Client while preserving the Unix socket dialer so credentials and
// request bodies can never fall back to TCP host "xpf:80" (#20390).
func NewUnix(sockPath string, opts ...Option) *Client {
	unixDial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
	}
	c := &Client{
		baseURL: "http://xpf",
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: defaultCheckRedirect,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: defaultCheckRedirect}
	if c.httpClient != nil {
		cloned := *c.httpClient
		if cloned.CheckRedirect == nil {
			cloned.CheckRedirect = defaultCheckRedirect
		}
		hc = &cloned
	}
	switch tr := hc.Transport.(type) {
	case nil:
		hc.Transport = &http.Transport{DialContext: unixDial}
	case *http.Transport:
		if tr == nil {
			hc.Transport = &http.Transport{DialContext: unixDial}
			break
		}
		clonedTr := tr.Clone()
		clonedTr.Proxy = nil
		clonedTr.Dial = nil
		clonedTr.DialTLS = nil
		clonedTr.DialTLSContext = nil
		clonedTr.DialContext = unixDial
		hc.Transport = clonedTr
	default:
		hc.Transport = unixRejectTransport{}
	}
	c.httpClient = hc
	return c
}

// Close closes idle keep-alive connections held by the underlying HTTP client.
func (c *Client) Close() error {
	c.CloseIdleConnections()
	return nil
}

// CloseIdleConnections closes any idle connections on the underlying HTTP transport.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// SetSession updates the client's default X-Config-Session token.
func (c *Client) SetSession(sessionID string) {
	c.sessionMu.Lock()
	c.configSession = sessionID
	c.sessionRev++
	c.sessionMu.Unlock()
}

// clearSessionIfMatch clears the client's cached default session token only if
// the cache still holds the exact token and revision that the completed
// ExitConfig request carried (#19947).
func (c *Client) clearSessionIfMatch(sessionID string, expectedRev uint64) {
	if sessionID == "" {
		return
	}
	c.sessionMu.Lock()
	if c.configSession == sessionID && c.sessionRev == expectedRev {
		c.configSession = ""
		c.sessionRev++
	}
	c.sessionMu.Unlock()
}

// Session returns the client's currently active X-Config-Session token.
func (c *Client) Session() string {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.configSession
}

// ReqOption tunes headers on a single API request.
type ReqOption func(http.Header)

// IfMatch guards a configuration mutation with RFC 9110 optimistic concurrency.
// Accepts either a quoted strong ETag (`"abc..."`) or a bare hex digest (`abc...`)
// or `"*"`. When the server's current ETag differs, the server returns HTTP 412
// Precondition Failed (inspectable via IsPreconditionFailed).
func IfMatch(etag string) ReqOption {
	return func(h http.Header) {
		tag := normalizeStrongETagArg(etag)
		if tag != "" {
			h.Set("If-Match", tag)
		}
	}
}

// IfNoneMatch adds an RFC 9110 If-None-Match header to a safe GET request.
func IfNoneMatch(etag string) ReqOption {
	return func(h http.Header) {
		tag := normalizeStrongETagArg(etag)
		if tag != "" {
			h.Set("If-None-Match", tag)
		}
	}
}

// WithSession overrides X-Config-Session for a single request.
func WithSession(sessionID string) ReqOption {
	return func(h http.Header) {
		if sessionID != "" {
			h.Set(ConfigSessionHeader, sessionID)
		}
	}
}

func normalizeStrongETagArg(etag string) string {
	tag := strings.TrimSpace(etag)
	if tag == "" || tag == "*" {
		return tag
	}
	if len(tag) >= 2 && strings.HasPrefix(tag, `"`) && strings.HasSuffix(tag, `"`) {
		return tag
	}
	if len(tag) >= 4 && strings.HasPrefix(tag, `W/"`) && strings.HasSuffix(tag, `"`) {
		return tag
	}
	return `"` + tag + `"`
}

// APIError is a structured error returned by the xpf REST API.
type APIError struct {
	Status       int
	Message      string
	ETag         string
	ExpectedETag string
	CurrentETag  string
	RawData      json.RawMessage
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("xpf api (%d): %s", e.Status, e.Message)
	}
	return fmt.Sprintf("xpf api (%d)", e.Status)
}

// IsNotFound reports whether err represents an HTTP 404 response.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// IsConflict reports whether err represents an HTTP 409 lock/conflict response.
func IsConflict(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusConflict
}

// IsNotModified reports whether err represents an HTTP 304 Not Modified response.
func IsNotModified(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotModified
}

// IsPreconditionFailed reports whether err represents an HTTP 412 Precondition
// Failed response (stale ETag / If-Match mismatch) and returns the server's
// current ETag so callers can re-read and retry cleanly.
func IsPreconditionFailed(err error) (currentETag string, ok bool) {
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusPreconditionFailed {
		return "", false
	}
	if ae.CurrentETag != "" {
		return ae.CurrentETag, true
	}
	return ae.ETag, true
}

// ConfigCommitResult is the typed payload returned by Commit / CommitCheck /
// CommitConfirmed.
type ConfigCommitResult struct {
	Status   string   `json:"status"`
	Warnings []string `json:"warnings,omitempty"`
}

// SSEEvent represents one decoded Server-Sent Event frame, or a terminal stream
// read error when Err is non-nil.
type SSEEvent struct {
	ID    string
	Event string
	Data  json.RawMessage
	Err   error
}

type rawResponseEnvelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
}

func (c *Client) applyAuthHeaders(req *http.Request) {
	_, _ = c.applyAuthHeadersWithSession(req)
}

func (c *Client) applyAuthHeadersWithSession(req *http.Request) (sentSession string, sessionRev uint64) {
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	} else if c.basicUser != "" {
		req.SetBasicAuth(c.basicUser, c.basicPass)
	}
	override := req.Header.Get(ConfigSessionHeader)
	c.sessionMu.RLock()
	cached := c.configSession
	rev := c.sessionRev
	c.sessionMu.RUnlock()
	if override != "" {
		return override, rev
	}
	if cached != "" {
		req.Header.Set(ConfigSessionHeader, cached)
	}
	return cached, rev
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any, opts ...ReqOption) (http.Header, error) {
	hdr, _, _, err := c.doWithSession(ctx, method, path, body, out, opts...)
	return hdr, err
}

func (c *Client) doWithSession(ctx context.Context, method, path string, body any, out any, opts ...ReqOption) (http.Header, string, uint64, error) {
	var rd io.Reader
	hasBody := false
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, "", 0, fmt.Errorf("marshal request body: %w", err)
		}
		rd = bytes.NewReader(data)
		hasBody = true
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rd)
	if err != nil {
		return nil, "", 0, err
	}
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, opt := range opts {
		if opt != nil {
			opt(req.Header)
		}
	}
	sentSession, sessionRev := c.applyAuthHeadersWithSession(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, sentSession, sessionRev, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return resp.Header, sentSession, sessionRev, &APIError{
			Status:  http.StatusNotModified,
			Message: "not modified",
			ETag:    resp.Header.Get("ETag"),
		}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return resp.Header, sentSession, sessionRev, err
	}
	if len(raw) > maxResponseBytes {
		return resp.Header, sentSession, sessionRev, fmt.Errorf("response from %s %s exceeds %d MiB limit", method, path, maxResponseBytes>>20)
	}

	var env rawResponseEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		if resp.StatusCode >= 400 {
			return resp.Header, sentSession, sessionRev, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw)), ETag: resp.Header.Get("ETag")}
		}
		return resp.Header, sentSession, sessionRev, fmt.Errorf("decode response (%d): %w", resp.StatusCode, err)
	}

	if resp.StatusCode >= 400 || !env.Success {
		ae := &APIError{
			Status:  resp.StatusCode,
			Message: env.Error,
			ETag:    resp.Header.Get("ETag"),
			RawData: env.Data,
		}
		if resp.StatusCode == http.StatusPreconditionFailed && len(env.Data) > 0 {
			var pf api.PreconditionFailedData
			if json.Unmarshal(env.Data, &pf) == nil {
				ae.ExpectedETag = pf.Expected
				ae.CurrentETag = pf.Current
			}
		}
		return resp.Header, sentSession, sessionRev, ae
	}

	if out != nil && len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return resp.Header, sentSession, sessionRev, fmt.Errorf("decode response data: %w", err)
		}
	}
	return resp.Header, sentSession, sessionRev, nil
}

// --- Configuration CRUD, ETag & Diff Impact ---------------------------------

// GetConfig fetches the compiled active configuration as a read-only typed
// ActiveConfig projection and its strong ETag (#19602). Populated credentials
// redacted by the server to config.SecretRedacted remain zero-valued in the
// embedded *config.Config and are recorded in ActiveConfig.RedactedSecrets.
func (c *Client) GetConfig(ctx context.Context, opts ...ReqOption) (*ActiveConfig, string, error) {
	var raw json.RawMessage
	hdr, err := c.do(ctx, http.MethodGet, "/api/v1/config", nil, &raw, opts...)
	if err != nil {
		return nil, hdr.Get("ETag"), err
	}
	cfg, err := decodeActiveConfig(raw)
	if err != nil {
		return nil, hdr.Get("ETag"), fmt.Errorf("decode response data: %w", err)
	}
	return cfg, hdr.Get("ETag"), nil
}

// ShowConfig fetches the redacted configuration text (target: "active" or
// "candidate"; format: "text", "set", "json", "xml", "inheritance") and its ETag.
func (c *Client) ShowConfig(ctx context.Context, target, format, path string, opts ...ReqOption) (string, string, error) {
	q := url.Values{}
	if target != "" {
		q.Set("target", target)
	}
	if format != "" {
		q.Set("format", format)
	}
	if path != "" {
		q.Set("path", path)
	}
	u := "/api/v1/config/show"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var out api.TextResponse
	hdr, err := c.do(ctx, http.MethodGet, u, nil, &out, opts...)
	return out.Output, hdr.Get("ETag"), err
}

// ExportConfig exports the redacted active configuration and its strong ETag.
func (c *Client) ExportConfig(ctx context.Context, format string, opts ...ReqOption) (string, string, error) {
	u := "/api/v1/config/export"
	if format != "" {
		u += "?format=" + url.QueryEscape(format)
	}
	var out api.TextResponse
	hdr, err := c.do(ctx, http.MethodGet, u, nil, &out, opts...)
	return out.Output, hdr.Get("ETag"), err
}

// ConfigStatus returns configuration-mode lock/dirty/confirm status.
func (c *Client) ConfigStatus(ctx context.Context) (api.ConfigModeStatus, error) {
	var out api.ConfigModeStatus
	_, err := c.do(ctx, http.MethodGet, "/api/v1/config/status", nil, &out)
	return out, err
}

// EnterConfig acquires a REST configuration session lock, stores the issued
// session token on the Client, and returns it.
func (c *Client) EnterConfig(ctx context.Context, opts ...ReqOption) (string, error) {
	var out struct {
		Status    string `json:"status"`
		SessionID string `json:"session_id"`
	}
	_, err := c.do(ctx, http.MethodPost, "/api/v1/config/enter", nil, &out, opts...)
	if err != nil {
		return "", err
	}
	if out.SessionID != "" {
		c.SetSession(out.SessionID)
	}
	return out.SessionID, nil
}

// ExitConfig releases the REST configuration session lock and clears the
// client's cached session token on success only if the cache still matches the
// session and revision sent on the request (#19947).
func (c *Client) ExitConfig(ctx context.Context, opts ...ReqOption) error {
	_, sentSession, rev, err := c.doWithSession(ctx, http.MethodPost, "/api/v1/config/exit", nil, nil, opts...)
	if err == nil {
		c.clearSessionIfMatch(sentSession, rev)
	}
	return err
}

// SetConfig stages a Junos `set` path on the candidate configuration.
func (c *Client) SetConfig(ctx context.Context, input string, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/set", api.ConfigSetRequest{Input: input}, nil, opts...)
	return hdr.Get("ETag"), err
}

// DeleteConfig stages a Junos `delete` path on the candidate configuration.
func (c *Client) DeleteConfig(ctx context.Context, input string, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/delete", api.ConfigSetRequest{Input: input}, nil, opts...)
	return hdr.Get("ETag"), err
}

// ActivateConfig clears the inactive marker at input on the candidate config.
func (c *Client) ActivateConfig(ctx context.Context, input string, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/activate", api.ConfigSetRequest{Input: input}, nil, opts...)
	return hdr.Get("ETag"), err
}

// DeactivateConfig marks input inactive on the candidate config.
func (c *Client) DeactivateConfig(ctx context.Context, input string, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/deactivate", api.ConfigSetRequest{Input: input}, nil, opts...)
	return hdr.Get("ETag"), err
}

// LoadConfig loads configuration text into the candidate (mode: "merge",
// "override", "set", or "rescue").
func (c *Client) LoadConfig(ctx context.Context, mode, content string, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/load", api.ConfigLoadRequest{Mode: mode, Content: content}, nil, opts...)
	return hdr.Get("ETag"), err
}

// RollbackConfig loads rollback slot n (0 = revert to active) into candidate.
func (c *Client) RollbackConfig(ctx context.Context, n int, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/rollback", api.ConfigRollbackRequest{N: n}, nil, opts...)
	return hdr.Get("ETag"), err
}

// CompareConfig returns the redacted hierarchical diff comparing active (or
// rollback N when rollback > 0) against candidate. Negative rollback selectors
// are rejected before issuing a request (#19604).
func (c *Client) CompareConfig(ctx context.Context, rollback int) (string, error) {
	if rollback < 0 {
		return "", fmt.Errorf("invalid rollback %d: must be non-negative (0 = active)", rollback)
	}
	u := "/api/v1/config/compare"
	if rollback > 0 {
		u += "?rollback=" + strconv.Itoa(rollback)
	}
	var out api.TextResponse
	_, err := c.do(ctx, http.MethodGet, u, nil, &out)
	return out.Output, err
}

// DiffConfig retrieves the redacted diff and structured restart-impact plan.
// When candidateText is empty it queries GET /api/v1/config/diff (active vs
// current candidate); when non-empty it posts candidateText to
// POST /api/v1/config/diff without mutating candidate state.
func (c *Client) DiffConfig(ctx context.Context, candidateText string, opts ...ReqOption) (*api.ConfigDiffResponse, error) {
	var out api.ConfigDiffResponse
	var err error
	if candidateText == "" {
		_, err = c.do(ctx, http.MethodGet, "/api/v1/config/diff", nil, &out, opts...)
	} else {
		_, err = c.do(ctx, http.MethodPost, "/api/v1/config/diff", api.ConfigDiffRequest{Candidate: candidateText}, &out, opts...)
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// CommitCheck validates the staged candidate configuration without promoting it.
func (c *Client) CommitCheck(ctx context.Context, opts ...ReqOption) (ConfigCommitResult, error) {
	var out ConfigCommitResult
	_, err := c.do(ctx, http.MethodPost, "/api/v1/config/commit-check", nil, &out, opts...)
	return out, err
}

// Commit promotes the candidate configuration to active, returning any warnings
// and the new active strong ETag.
func (c *Client) Commit(ctx context.Context, opts ...ReqOption) (ConfigCommitResult, string, error) {
	var out ConfigCommitResult
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/commit", nil, &out, opts...)
	return out, hdr.Get("ETag"), err
}

// CommitConfirmed promotes the candidate configuration with an automatic
// rollback timer of minutes.
func (c *Client) CommitConfirmed(ctx context.Context, minutes int, opts ...ReqOption) (ConfigCommitResult, string, error) {
	var out ConfigCommitResult
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/commit-confirmed", api.CommitConfirmedRequest{Minutes: minutes}, &out, opts...)
	return out, hdr.Get("ETag"), err
}

// ConfirmCommit confirms an active commit-confirmed timer and returns the
// active strong ETag.
func (c *Client) ConfirmCommit(ctx context.Context, opts ...ReqOption) (string, error) {
	hdr, err := c.do(ctx, http.MethodPost, "/api/v1/config/confirm", nil, nil, opts...)
	return hdr.Get("ETag"), err
}

// ConfigHistory returns commit rollback history metadata.
func (c *Client) ConfigHistory(ctx context.Context) ([]api.HistoryEntry, error) {
	var out []api.HistoryEntry
	_, err := c.do(ctx, http.MethodGet, "/api/v1/config/history", nil, &out)
	return out, err
}

// --- Operational State ------------------------------------------------------

// Status returns daemon uptime, dataplane/config load flags, and zone/session counts.
func (c *Client) Status(ctx context.Context) (api.StatusResponse, error) {
	var out api.StatusResponse
	_, err := c.do(ctx, http.MethodGet, "/api/v1/status", nil, &out)
	return out, err
}

// GlobalStats returns global dataplane and kernel host-inbound statistics.
func (c *Client) GlobalStats(ctx context.Context) (api.GlobalStats, error) {
	var out api.GlobalStats
	_, err := c.do(ctx, http.MethodGet, "/api/v1/statistics/global", nil, &out)
	return out, err
}

// Interfaces returns interface counters and zone bindings.
func (c *Client) Interfaces(ctx context.Context) ([]api.InterfaceStats, error) {
	var out []api.InterfaceStats
	_, err := c.do(ctx, http.MethodGet, "/api/v1/interfaces", nil, &out)
	return out, err
}

// Zones returns configured security zones and runtime counters.
func (c *Client) Zones(ctx context.Context) ([]api.ZoneInfo, error) {
	var out []api.ZoneInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/security/zones", nil, &out)
	return out, err
}

// Policies returns security policy rules and counters.
func (c *Client) Policies(ctx context.Context) ([]api.PolicyInfo, error) {
	var out []api.PolicyInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/security/policies", nil, &out)
	return out, err
}

// Routes returns static routing table entries.
func (c *Client) Routes(ctx context.Context) ([]api.RouteInfo, error) {
	var out []api.RouteInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/routes", nil, &out)
	return out, err
}

// SessionSummary returns aggregate active session counts.
func (c *Client) SessionSummary(ctx context.Context) (api.SessionSummary, error) {
	var out api.SessionSummary
	_, err := c.do(ctx, http.MethodGet, "/api/v1/security/sessions/summary", nil, &out)
	return out, err
}

// --- Ephemeral RIB Lease API ------------------------------------------------

// RegisterEphemeralSource registers or refreshes a named ephemeral route source
// and its lease TTL.
func (c *Client) RegisterEphemeralSource(ctx context.Context, source string, req api.EphemeralSourceRequest) (api.EphemeralSourceInfo, error) {
	var out api.EphemeralSourceInfo
	_, err := c.do(ctx, http.MethodPut, "/api/v1/routing/ephemeral/sources/"+url.PathEscape(source), req, &out)
	return out, err
}

// DeleteEphemeralSource unregisters an ephemeral route source and withdraws all
// routes it installed.
func (c *Client) DeleteEphemeralSource(ctx context.Context, source string) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/routing/ephemeral/sources/"+url.PathEscape(source), nil, nil)
	return err
}

// ListEphemeralSources lists all active ephemeral route sources.
func (c *Client) ListEphemeralSources(ctx context.Context) ([]api.EphemeralSourceInfo, error) {
	var out []api.EphemeralSourceInfo
	_, err := c.do(ctx, http.MethodGet, "/api/v1/routing/ephemeral/sources", nil, &out)
	return out, err
}

// GetEphemeralSource returns metadata and installed routes for one source.
func (c *Client) GetEphemeralSource(ctx context.Context, source string) (api.EphemeralSourceDetail, error) {
	var out api.EphemeralSourceDetail
	_, err := c.do(ctx, http.MethodGet, "/api/v1/routing/ephemeral/sources/"+url.PathEscape(source), nil, &out)
	return out, err
}

// UpsertEphemeralRoutes incrementally installs/replaces routes for source and
// refreshes its lease.
func (c *Client) UpsertEphemeralRoutes(ctx context.Context, source string, routes []api.EphemeralRouteSpec) (api.EphemeralApplyResult, error) {
	var out api.EphemeralApplyResult
	_, err := c.do(ctx, http.MethodPost, "/api/v1/routing/ephemeral/sources/"+url.PathEscape(source)+"/routes",
		api.EphemeralRoutesRequest{Routes: routes}, &out)
	return out, err
}

// SyncEphemeralRoutes declaratively replaces source's entire route set and
// refreshes its lease.
func (c *Client) SyncEphemeralRoutes(ctx context.Context, source string, routes []api.EphemeralRouteSpec) (api.EphemeralApplyResult, error) {
	var out api.EphemeralApplyResult
	_, err := c.do(ctx, http.MethodPost, "/api/v1/routing/ephemeral/sources/"+url.PathEscape(source)+"/routes:sync",
		api.EphemeralRoutesRequest{Routes: routes}, &out)
	return out, err
}

// DeleteEphemeralRoute withdraws a single prefix owned by source.
func (c *Client) DeleteEphemeralRoute(ctx context.Context, source, table, prefix string) error {
	q := url.Values{}
	if table != "" {
		q.Set("table", table)
	}
	q.Set("prefix", prefix)
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/routing/ephemeral/sources/"+url.PathEscape(source)+"/routes?"+q.Encode(), nil, nil)
	return err
}

// ListEphemeralRoutes lists ephemeral RIB routes (optionally scoped to table
// and/or active winning FIB entries only).
func (c *Client) ListEphemeralRoutes(ctx context.Context, table string, activeOnly bool) ([]api.EphemeralRouteView, error) {
	q := url.Values{}
	if table != "" {
		q.Set("table", table)
	}
	if activeOnly {
		q.Set("active_only", "true")
	}
	u := "/api/v1/routing/ephemeral/routes"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var out []api.EphemeralRouteView
	_, err := c.do(ctx, http.MethodGet, u, nil, &out)
	return out, err
}

// --- SSE Event & Log Streaming ----------------------------------------------

// StreamEvents subscribes to GET /api/v1/events/stream (optional comma-separated
// category filter: session,policy,screen,firewall) and delivers decoded SSE
// frames until ctx is cancelled or the server closes the stream.
func (c *Client) StreamEvents(ctx context.Context, category string) (<-chan SSEEvent, error) {
	u := "/api/v1/events/stream"
	if category != "" {
		u += "?category=" + url.QueryEscape(category)
	}
	return c.openSSE(ctx, u)
}

// StreamLogs subscribes to GET /api/v1/logs/stream (optional severity and
// category filters) and delivers decoded SSE frames until ctx is cancelled.
func (c *Client) StreamLogs(ctx context.Context, severity, category string) (<-chan SSEEvent, error) {
	q := url.Values{}
	if severity != "" {
		q.Set("severity", severity)
	}
	if category != "" {
		q.Set("category", category)
	}
	u := "/api/v1/logs/stream"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return c.openSSE(ctx, u)
}

func (c *Client) openSSE(ctx context.Context, path string) (<-chan SSEEvent, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	c.applyAuthHeaders(req)

	// Clone the configured HTTP client preserving Transport, CheckRedirect,
	// and Jar while disabling the per-request Timeout for long-lived streams.
	streamClient := *c.httpClient
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		var env rawResponseEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error != "" {
			return nil, &APIError{Status: resp.StatusCode, Message: env.Error}
		}
		return nil, &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	mediaType, _, parseErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if parseErr != nil || !strings.EqualFold(mediaType, "text/event-stream") {
		resp.Body.Close()
		return nil, fmt.Errorf("unexpected SSE Content-Type %q (expected text/event-stream)", resp.Header.Get("Content-Type"))
	}

	ch := make(chan SSEEvent, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()

		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64<<10), 1<<20)

		var cur SSEEvent
		var dataLines []string
		flush := func() bool {
			if len(dataLines) == 0 && cur.ID == "" && cur.Event == "" {
				return true
			}
			cur.Data = json.RawMessage(strings.Join(dataLines, "\n"))
			ev := cur
			cur = SSEEvent{}
			dataLines = dataLines[:0]
			select {
			case ch <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}

		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if !flush() {
					return
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			switch {
			case strings.HasPrefix(line, "id:"):
				cur.ID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			case strings.HasPrefix(line, "event:"):
				cur.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				val := strings.TrimPrefix(line, "data:")
				if strings.HasPrefix(val, " ") {
					val = val[1:]
				}
				dataLines = append(dataLines, val)
			}
		}
		if err := sc.Err(); err != nil && ctx.Err() == nil {
			select {
			case ch <- SSEEvent{Err: err}:
			case <-ctx.Done():
			}
		}
	}()

	return ch, nil
}
