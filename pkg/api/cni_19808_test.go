package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/osident"
)

type stubCNIManager struct {
	mu           sync.Mutex
	ports        map[string]CNIPortInfo
	shuttingDown bool
	capacity     int
}

func newStubCNIManager() *stubCNIManager {
	return &stubCNIManager{
		ports:    make(map[string]CNIPortInfo),
		capacity: 16,
	}
}

func (m *stubCNIManager) AttachPort(_ context.Context, req CNIAttachRequest) (CNIPortInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shuttingDown {
		return CNIPortInfo{}, ErrCNIShuttingDown
	}
	if _, exists := m.ports[req.HostIf]; !exists && len(m.ports) >= m.capacity {
		return CNIPortInfo{}, ErrCNICapacityExceeded
	}
	info := CNIPortInfo{
		HostIf:     req.HostIf,
		Mode:       req.Mode,
		PodIP:      req.PodIP,
		Gateway:    req.Gateway,
		Zone:       req.Zone,
		VRF:        req.VRF,
		MemifSock:  req.MemifSock,
		AttachedAt: time.Now().UTC(),
	}
	m.ports[req.HostIf] = info
	return info, nil
}

func (m *stubCNIManager) DetachPort(_ context.Context, hostIf string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, existed := m.ports[hostIf]
	delete(m.ports, hostIf)
	return existed, nil
}

func (m *stubCNIManager) ListPorts() []CNIPortInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]CNIPortInfo, 0, len(m.ports))
	for _, p := range m.ports {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostIf < out[j].HostIf })
	return out
}

func TestCNIEndpointsAttachDetachListAndValidation19808(t *testing.T) {
	mgr := newStubCNIManager()
	srv := NewServer(Config{
		CNIMgrFn: func() CNIManager { return mgr },
	})

	doDirect := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		switch method + " " + target {
		case "POST /api/v1/cni/attach":
			srv.cniAttachHandler(rec, req)
		case "POST /api/v1/cni/detach":
			srv.cniDetachHandler(rec, req)
		case "GET /api/v1/cni/ports":
			srv.cniPortsHandler(rec, req)
		default:
			t.Fatalf("unexpected target %s %s", method, target)
		}
		return rec
	}

	// Invalid JSON fails with 400.
	if rec := doDirect(http.MethodPost, "/api/v1/cni/attach", "{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed attach JSON status = %d, want 400", rec.Code)
	}
	if rec := doDirect(http.MethodPost, "/api/v1/cni/detach", "{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed detach JSON status = %d, want 400", rec.Code)
	}

	// Negative validation matrix (Seat 1 m1/m2, Seat 3 M4).
	invalidAttachBodies := []struct {
		name string
		body string
	}{
		{"memif_missing_sock", `{"host_if":"xpf0abc","mode":"memif","pod_ip":"10.244.0.10","gateway":"169.254.1.1"}`},
		{"memif_unsupported", `{"host_if":"xpf0abc","mode":"memif","pod_ip":"10.244.0.10","gateway":"169.254.1.1","memif_sock":"/run/xpf/memif/a.sock"}`},
		{"veth_with_memif_sock", `{"host_if":"xpf0abc","mode":"veth","pod_ip":"10.244.0.10","gateway":"169.254.1.1","memif_sock":"/run/xpf/memif/a.sock"}`},
		{"unspecified_pod_ip", `{"host_if":"xpf0abc","mode":"veth","pod_ip":"0.0.0.0","gateway":"169.254.1.1"}`},
		{"loopback_pod_ip", `{"host_if":"xpf0abc","mode":"veth","pod_ip":"127.0.0.1","gateway":"169.254.1.1"}`},
		{"multicast_pod_ip", `{"host_if":"xpf0abc","mode":"veth","pod_ip":"224.0.0.1","gateway":"169.254.1.1"}`},
		{"unspecified_gateway", `{"host_if":"xpf0abc","mode":"veth","pod_ip":"10.244.0.10","gateway":"0.0.0.0"}`},
		{"memif_sock_traversal", `{"host_if":"xpf0abc","mode":"memif","pod_ip":"10.244.0.10","gateway":"169.254.1.1","memif_sock":"/run/xpf/../etc/passwd"}`},
		{"memif_sock_overlong", `{"host_if":"xpf0abc","mode":"memif","pod_ip":"10.244.0.10","gateway":"169.254.1.1","memif_sock":"/` + strings.Repeat("a", 120) + `"}`},
		{"bad_mode", `{"host_if":"xpf0abc","mode":"dpdk","pod_ip":"10.244.0.10","gateway":"169.254.1.1"}`},
		{"bad_host_if", `{"host_if":"../bad","mode":"veth","pod_ip":"10.244.0.10","gateway":"169.254.1.1"}`},
	}
	for _, tc := range invalidAttachBodies {
		if rec := doDirect(http.MethodPost, "/api/v1/cni/attach", tc.body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Valid veth attach.
	rec := doDirect(http.MethodPost, "/api/v1/cni/attach",
		`{"host_if":"xpf0abc","mode":"veth","pod_ip":"10.244.0.10","gateway":"169.254.1.1","zone":"pods","vrf":"default"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid attach status = %d body=%s", rec.Code, rec.Body.String())
	}

	// Second valid veth attach (memif is rejected with 400 per #20037).
	rec = doDirect(http.MethodPost, "/api/v1/cni/attach",
		`{"host_if":"xpf1def","mode":"veth","pod_ip":"10.244.0.11","gateway":"169.254.1.1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("second valid veth attach status = %d body=%s", rec.Code, rec.Body.String())
	}

	// List ports returns deterministic sorted order.
	rec = doDirect(http.MethodGet, "/api/v1/cni/ports", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list ports status = %d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Success bool          `json:"success"`
		Data    []CNIPortInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if !listResp.Success || len(listResp.Data) != 2 || listResp.Data[0].HostIf != "xpf0abc" || listResp.Data[1].HostIf != "xpf1def" {
		t.Fatalf("unexpected ports list: %+v", listResp)
	}

	// Capacity exhaustion -> 507, shutting down -> 503.
	mgr.mu.Lock()
	mgr.capacity = 2
	mgr.mu.Unlock()
	if rec := doDirect(http.MethodPost, "/api/v1/cni/attach",
		`{"host_if":"xpf2ghi","mode":"veth","pod_ip":"10.244.0.12","gateway":"169.254.1.1"}`); rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("capacity exceeded status = %d, want 507", rec.Code)
	}
	mgr.mu.Lock()
	mgr.shuttingDown = true
	mgr.mu.Unlock()
	if rec := doDirect(http.MethodPost, "/api/v1/cni/attach",
		`{"host_if":"xpf2ghi","mode":"veth","pod_ip":"10.244.0.12","gateway":"169.254.1.1"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutting down status = %d, want 503", rec.Code)
	}
	mgr.mu.Lock()
	mgr.shuttingDown = false
	mgr.mu.Unlock()

	// Idempotent detach: first existed=true, second existed=false (still 200).
	rec = doDirect(http.MethodPost, "/api/v1/cni/detach", `{"host_if":"xpf0abc"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("first detach status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doDirect(http.MethodPost, "/api/v1/cni/detach", `{"host_if":"xpf0abc"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("second idempotent detach status = %d body=%s", rec.Code, rec.Body.String())
	}

	// Nil CNIMgrFn returns 503 cleanly.
	nilSrv := NewServer(Config{})
	nilReq := httptest.NewRequest(http.MethodGet, "/api/v1/cni/ports", nil)
	nilRec := httptest.NewRecorder()
	nilSrv.cniPortsHandler(nilRec, nilReq)
	if nilRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil CNIMgrFn status = %d, want 503", nilRec.Code)
	}
}

func shortUnixTempDir19808(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "xpf-19808-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestCNIUnixSocketRealPeerCredAndAPIAuthBypass19808(t *testing.T) {
	// Proves real Linux kernel SO_PEERCRED (PeerLookupFn: nil!) works over AF_UNIX
	// even when HTTP API-key / Basic auth (AuthConfig) is configured, AND enforces
	// RBAC login-class authorization (Seat 1 C4, Seat 2 F8, Seat 3 C5).
	mgr := newStubCNIManager()
	myUID := os.Getuid()
	auth := &AuthConfig{
		APIKeys: map[string]bool{"$2a$10$dummyverifier": true},
	}

	var storeCfg string
	if myUID != 0 {
		id := osident.ForUID(myUID)
		if !id.Resolved() {
			t.Fatalf("osident.ForUID(%d) unresolved: %v", myUID, id.Reason)
		}
		storeCfg = fmt.Sprintf("system {\n    login {\n        user %s {\n            class super-user;\n        }\n    }\n}\n", id.Name)
	}

	// Case 1: Super-user UID via real SO_PEERCRED succeeds WITHOUT sending an API key.
	cfg := Config{
		CNIMgrFn: func() CNIManager { return mgr },
		Auth:     auth,
		// PeerLookupFn intentionally nil -> exercises real SO_PEERCRED unixPeerIdentity!
	}
	if storeCfg != "" {
		cfg.Store = authzStore(t, storeCfg)
	}
	srv := NewServer(cfg)

	sockPath := filepath.Join(shortUnixTempDir19808(t), "api.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeUnixListener(ctx, ln, sockPath)
	}()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}

	// Mirrors cmd/xpf-cni/backend_linux.go verbatim ("http://xpf/api/v1/cni/...") with NO auth headers.
	body := `{"host_if":"xpfpod01","mode":"veth","pod_ip":"10.244.1.5","gateway":"169.254.1.1","zone":"trust"}`
	resp, err := client.Post("http://xpf/api/v1/cni/attach", "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("POST /api/v1/cni/attach over unix socket: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unix attach with Auth configured status = %d, want 200", resp.StatusCode)
	}

	getResp, err := client.Get("http://xpf/api/v1/cni/ports")
	if err != nil {
		t.Fatalf("GET /api/v1/cni/ports over unix socket: %v", err)
	}
	var parsed struct {
		Success bool          `json:"success"`
		Data    []CNIPortInfo `json:"data"`
	}
	if err := json.NewDecoder(getResp.Body).Decode(&parsed); err != nil {
		t.Fatalf("decode ports: %v", err)
	}
	_ = getResp.Body.Close()
	if len(parsed.Data) != 1 || parsed.Data[0].HostIf != "xpfpod01" {
		t.Fatalf("unexpected ports over unix socket: %+v", parsed)
	}

	detResp, err := client.Post("http://xpf/api/v1/cni/detach", "application/json", bytes.NewBufferString(`{"host_if":"xpfpod01"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/cni/detach over unix socket: %v", err)
	}
	_ = detResp.Body.Close()
	if detResp.StatusCode != http.StatusOK {
		t.Fatalf("unix detach status = %d, want 200", detResp.StatusCode)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeUnixListener returned error: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected unix socket %q removed on shutdown, stat err=%v", sockPath, err)
	}

	// Case 2: Read-only login class over AF_UNIX is denied 403 on attach/detach
	// while permitted on GET /api/v1/cni/ports.
	roUser := "nobody"
	var roPeerFn func(net.Addr, net.Addr) authz.PeerIdentity
	if myUID != 0 {
		roUser = osident.ForUID(myUID).Name
		// PeerLookupFn stays nil -> tests real SO_PEERCRED for read-only denial too!
	} else {
		// When running tests as root, resolve a non-root OS account to test read-only denial.
		roPeerFn = func(_, _ net.Addr) authz.PeerIdentity {
			return authz.PeerIdentity{OK: true, Local: true, UID: 65534}
		}
		if id := osident.ForUID(65534); id.Resolved() {
			roUser = id.Name
		}
	}
	roStore := authzStore(t, fmt.Sprintf("system {\n    login {\n        user %s {\n            class read-only;\n        }\n    }\n}\n", roUser))
	roSrv := NewServer(Config{
		CNIMgrFn:     func() CNIManager { return mgr },
		Store:        roStore,
		Auth:         auth,
		PeerLookupFn: roPeerFn,
	})
	roSock := filepath.Join(shortUnixTempDir19808(t), "ro.sock")
	roLn, err := ListenUnix(roSock)
	if err != nil {
		t.Fatalf("ListenUnix ro: %v", err)
	}
	roCtx, roCancel := context.WithCancel(context.Background())
	roDone := make(chan error, 1)
	go func() {
		roDone <- roSrv.ServeUnixListener(roCtx, roLn, roSock)
	}()
	roTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", roSock)
		},
	}
	defer roTransport.CloseIdleConnections()
	roClient := &http.Client{Timeout: 5 * time.Second, Transport: roTransport}

	roAttach, err := roClient.Post("http://xpf/api/v1/cni/attach", "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("ro attach: %v", err)
	}
	_ = roAttach.Body.Close()
	if roAttach.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only attach status = %d, want 403", roAttach.StatusCode)
	}

	roDetach, err := roClient.Post("http://xpf/api/v1/cni/detach", "application/json", bytes.NewBufferString(`{"host_if":"xpfpod01"}`))
	if err != nil {
		t.Fatalf("ro detach: %v", err)
	}
	_ = roDetach.Body.Close()
	if roDetach.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only detach status = %d, want 403", roDetach.StatusCode)
	}

	roGet, err := roClient.Get("http://xpf/api/v1/cni/ports")
	if err != nil {
		t.Fatalf("ro ports: %v", err)
	}
	_ = roGet.Body.Close()
	if roGet.StatusCode != http.StatusOK {
		t.Fatalf("read-only GET /api/v1/cni/ports status = %d, want 200", roGet.StatusCode)
	}

	roCancel()
	if err := <-roDone; err != nil {
		t.Fatalf("ro ServeUnixListener error: %v", err)
	}
}
