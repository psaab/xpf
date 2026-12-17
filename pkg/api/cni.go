package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/nicjournal"
)

// maxUnixSunPathLen enforces Linux sockaddr_un.sun_path ceiling (108 bytes
// including trailing NUL terminator).
const maxUnixSunPathLen = 107

// CNIAttachRequest matches the JSON contract POSTed by cmd/xpf-cni to
// POST /api/v1/cni/attach (#19808).
type CNIAttachRequest struct {
	HostIf    string `json:"host_if"`
	Mode      string `json:"mode"`
	PodIP     string `json:"pod_ip"`
	Gateway   string `json:"gateway"`
	Zone      string `json:"zone,omitempty"`
	VRF       string `json:"vrf,omitempty"`
	MemifSock string `json:"memif_sock,omitempty"`
}

// CNIDetachRequest matches the JSON contract POSTed by cmd/xpf-cni to
// POST /api/v1/cni/detach (#19808).
type CNIDetachRequest struct {
	HostIf string `json:"host_if"`
}

// CNIPortInfo describes one ephemeral pod port attached to the dataplane.
type CNIPortInfo struct {
	HostIf     string    `json:"host_if"`
	Mode       string    `json:"mode"`
	PodIP      string    `json:"pod_ip"`
	Gateway    string    `json:"gateway"`
	Zone       string    `json:"zone,omitempty"`
	VRF        string    `json:"vrf,omitempty"`
	MemifSock  string    `json:"memif_sock,omitempty"`
	AttachedAt time.Time `json:"attached_at"`
}

// CNICapabilities advertises live CNI attach capability reported by
// GET /api/v1/cni/capabilities (#20622). Active host CNI conflist publication
// and DaemonSet provider readiness gate on Ready == true and the configured
// mode appearing in SupportedModes.
type CNICapabilities struct {
	Ready          bool     `json:"ready"`
	SupportedModes []string `json:"supported_modes"`
	Reason         string   `json:"reason,omitempty"`
}

// CNICapabilityProvider is optionally implemented by a CNIManager to advertise
// live CNI attach capability. Managers that do not implement it fail closed
// (Ready=false, SupportedModes=[]).
type CNICapabilityProvider interface {
	CNICapabilities() CNICapabilities
}

// CNIManager is the daemon-owned ephemeral CNI port lifecycle service.
type CNIManager interface {
	AttachPort(ctx context.Context, req CNIAttachRequest) (CNIPortInfo, error)
	DetachPort(ctx context.Context, hostIf string) (existed bool, err error)
	ListPorts() []CNIPortInfo
}

// ErrCNIShuttingDown is returned when the daemon is tearing down and rejects
// new ephemeral CNI port attachments.
var ErrCNIShuttingDown = errors.New("cni port manager is shutting down")

// ErrCNICapacityExceeded is returned when the bounded ephemeral CNI port table
// is full.
var ErrCNICapacityExceeded = errors.New("cni port table capacity exceeded")

func (s *Server) cniManager() CNIManager {
	if s == nil || s.cniMgrFn == nil {
		return nil
	}
	return s.cniMgrFn()
}

func validateUnixPath(label, p string) error {
	if p == "" {
		return fmt.Errorf("%s is empty", label)
	}
	if strings.IndexByte(p, 0) >= 0 {
		return fmt.Errorf("%s must not contain NUL bytes", label)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s %q must be an absolute path", label, p)
	}
	if len(p) > maxUnixSunPathLen {
		return fmt.Errorf("%s %q exceeds Linux sun_path limit (%d bytes)", label, p, maxUnixSunPathLen)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%s %q must not contain '..'", label, p)
		}
	}
	return nil
}

func validateCNIAttachRequest(req *CNIAttachRequest) error {
	req.HostIf = strings.TrimSpace(req.HostIf)
	if err := nicjournal.ValidateIfname(req.HostIf); err != nil {
		return fmt.Errorf("invalid host_if: %w", err)
	}
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.Mode == "" {
		req.Mode = "veth"
	}
	if req.Mode == "memif" {
		return errors.New("memif mode is not supported (external SOCK_SEQPACKET handshake and pod netdev plumbing not implemented, #20037)")
	}
	if req.Mode != "veth" {
		return fmt.Errorf("unsupported mode %q (want veth)", req.Mode)
	}
	req.PodIP = strings.TrimSpace(req.PodIP)
	podIP, err := parseCNIIP(req.PodIP)
	if err != nil {
		return fmt.Errorf("invalid pod_ip %q: %w", req.PodIP, err)
	}
	if podIP.IsUnspecified() || podIP.IsLoopback() || podIP.IsMulticast() {
		return fmt.Errorf("invalid pod_ip %s: unspecified, loopback, and multicast addresses are forbidden", podIP)
	}
	req.PodIP = podIP.String()

	req.Gateway = strings.TrimSpace(req.Gateway)
	if req.Gateway != "" {
		gw, err := netip.ParseAddr(req.Gateway)
		if err != nil {
			return fmt.Errorf("invalid gateway %q: %w", req.Gateway, err)
		}
		gw = gw.Unmap()
		if gw.IsUnspecified() || gw.IsLoopback() || gw.IsMulticast() {
			return fmt.Errorf("invalid gateway %s: unspecified, loopback, and multicast addresses are forbidden", gw)
		}
		if gw.Is6() != podIP.Is6() {
			return fmt.Errorf("pod_ip %s and gateway %s address family mismatch", podIP, gw)
		}
		req.Gateway = gw.String()
	}
	req.Zone = strings.TrimSpace(req.Zone)
	req.VRF = strings.TrimSpace(req.VRF)
	req.MemifSock = strings.TrimSpace(req.MemifSock)
	if req.MemifSock != "" {
		return errors.New("memif_sock must be empty when mode is veth")
	}
	return nil
}

func parseCNIIP(raw string) (netip.Addr, error) {
	if strings.Contains(raw, "/") {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Addr{}, err
		}
		return pfx.Addr().Unmap(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// POST /api/v1/cni/attach — attach an ephemeral pod port to the live dataplane.
func (s *Server) cniAttachHandler(w http.ResponseWriter, r *http.Request) {
	var req CNIAttachRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if err := validateCNIAttachRequest(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	mgr := s.cniManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "cni port manager not initialized")
		return
	}
	info, err := mgr.AttachPort(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, ErrCNIShuttingDown):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		case errors.Is(err, ErrCNICapacityExceeded):
			writeError(w, http.StatusInsufficientStorage, err.Error())
		default:
			writeError(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	writeOK(w, info)
}

// POST /api/v1/cni/detach — idempotently detach an ephemeral pod port.
func (s *Server) cniDetachHandler(w http.ResponseWriter, r *http.Request) {
	var req CNIDetachRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.HostIf = strings.TrimSpace(req.HostIf)
	if err := nicjournal.ValidateIfname(req.HostIf); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid host_if: %v", err))
		return
	}
	mgr := s.cniManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "cni port manager not initialized")
		return
	}
	existed, err := mgr.DetachPort(r.Context(), req.HostIf)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeOK(w, map[string]any{
		"host_if":  req.HostIf,
		"detached": true,
		"existed":  existed,
	})
}

// GET /api/v1/cni/ports — list attached ephemeral CNI pod ports.
func (s *Server) cniPortsHandler(w http.ResponseWriter, _ *http.Request) {
	mgr := s.cniManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "cni port manager not initialized")
		return
	}
	ports := mgr.ListPorts()
	if ports == nil {
		ports = []CNIPortInfo{}
	}
	writeOK(w, ports)
}

// GET /api/v1/cni/capabilities — advertise live CNI attach capability (#20622).
func (s *Server) cniCapabilitiesHandler(w http.ResponseWriter, _ *http.Request) {
	mgr := s.cniManager()
	if mgr == nil {
		writeError(w, http.StatusServiceUnavailable, "cni port manager not initialized")
		return
	}
	caps := CNICapabilities{
		Ready:          false,
		SupportedModes: []string{},
		Reason:         "cni capability reporting unavailable",
	}
	if cp, ok := mgr.(CNICapabilityProvider); ok {
		caps = cp.CNICapabilities()
		if caps.SupportedModes == nil {
			caps.SupportedModes = []string{}
		}
	}
	writeOK(w, caps)
}

// unixPeerIdentity resolves the local peer UID of an AF_UNIX connection via
// kernel SO_PEERCRED (fail-closed if credentials cannot be read).
func unixPeerIdentity(c *net.UnixConn) authz.PeerIdentity {
	if c == nil {
		return authz.PeerIdentity{Local: true, Detail: "nil unix connection"}
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return authz.PeerIdentity{Local: true, Detail: fmt.Sprintf("unix syscall conn: %v", err)}
	}
	var (
		ucred *unix.Ucred
		scErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, scErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return authz.PeerIdentity{Local: true, Detail: fmt.Sprintf("unix control: %v", err)}
	}
	if scErr != nil || ucred == nil {
		return authz.PeerIdentity{Local: true, Detail: fmt.Sprintf("SO_PEERCRED failed: %v", scErr)}
	}
	return authz.PeerIdentity{
		OK:     true,
		Local:  true,
		UID:    ucred.Uid,
		Detail: fmt.Sprintf("SO_PEERCRED pid=%d uid=%d", ucred.Pid, ucred.Uid),
	}
}

// ListenUnix binds a restricted (0600) Unix domain socket for local clients
// such as cmd/xpf-cni, safely unlinking only an existing stale socket file.
func ListenUnix(sockPath string) (net.Listener, error) {
	if err := validateUnixPath("api unix socket", sockPath); err != nil {
		return nil, err
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create api unix socket dir: %w", err)
	}
	if st, err := os.Lstat(sockPath); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket path %q", sockPath)
		}
		if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale api unix socket %q: %w", sockPath, err)
		}
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod api unix socket %q: %w", sockPath, err)
	}
	return ln, nil
}

// ServeUnixSocket serves the full REST API (including authz middleware with
// SO_PEERCRED peer identity) on a Unix domain socket until ctx is cancelled.
func (s *Server) ServeUnixSocket(ctx context.Context, sockPath string) error {
	ln, err := ListenUnix(sockPath)
	if err != nil {
		return err
	}
	return s.ServeUnixListener(ctx, ln, sockPath)
}

func statInode(path string) (dev, ino uint64, ok bool) {
	if path == "" {
		return 0, 0, false
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Dev), st.Ino, true
}

func removeSocketIfSameInode(path string, dev, ino uint64, haveInode bool) {
	if path == "" || !haveInode {
		return
	}
	curDev, curIno, ok := statInode(path)
	if ok && curDev == dev && curIno == ino {
		_ = os.Remove(path)
	}
}

// ServeUnixListener serves the REST API over an already-bound Unix listener
// until ctx is cancelled, shutting down gracefully and removing sockPath.
//
// Authentication policy (#19808): AF_UNIX connections authenticate strictly via
// kernel SO_PEERCRED -> PrincipalForUID (login-class RBAC + command regexes).
// Pinning a nil AuthConfig on the Unix leg's authSlot ensures web-management
// api-auth does not break local root/CNI callers with HTTP 401 while still
// enforcing full authorization in s.sharedBase.
func (s *Server) ServeUnixListener(ctx context.Context, ln net.Listener, sockPath string) error {
	if ln == nil {
		return errors.New("nil unix listener")
	}
	dev, ino, haveInode := statInode(sockPath)

	slot := s.newAuthSlot()
	slot.pin(nil)
	srv := &http.Server{
		Handler:           s.sharedBase,
		ConnContext:       s.connContextForAuthSlot(slot),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		shutErr := srv.Shutdown(shutCtx)
		cancel()
		if shutErr != nil {
			// Force-close stalled clients so Shutdown never blocks indefinitely (#19808).
			_ = srv.Close()
		}
		err := <-errCh
		removeSocketIfSameInode(sockPath, dev, ino, haveInode)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		removeSocketIfSameInode(sockPath, dev, ino, haveInode)
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
