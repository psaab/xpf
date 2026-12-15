package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/fwdstatus"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/routing"
)

const (
	// maxCNIEphemeralPorts bounds the per-node ephemeral CNI port table.
	maxCNIEphemeralPorts = 4096
	cniEphemeralSource   = "xpf-cni"
	cniEphemeralPref     = 50
)

// cniDataplanePlumber abstracts dataplane port attach/detach so unit and
// integration tests can verify CNI lifecycle without requiring root/AF_XDP.
type cniDataplanePlumber interface {
	AttachCNIPort(ctx context.Context, req api.CNIAttachRequest) error
	DetachCNIPort(ctx context.Context, hostIf string) error
}

type daemonCNIPortManager struct {
	d                 *Daemon
	plumber           cniDataplanePlumber
	nowFn             func() time.Time
	maxPort           int
	heartbeatInterval time.Duration

	// opMu serializes AttachPort/DetachPort/Close mutations so concurrent CNI
	// calls for the same host_if cannot race or interleave rollback state.
	opMu sync.Mutex

	shuttingDown atomic.Bool

	mu    sync.Mutex
	ports map[string]api.CNIPortInfo

	hbMu     sync.Mutex
	hbCancel context.CancelFunc
	hbDone   chan struct{}
}

func newDaemonCNIPortManager(d *Daemon, plumber cniDataplanePlumber) *daemonCNIPortManager {
	return &daemonCNIPortManager{
		d:                 d,
		plumber:           plumber,
		nowFn:             time.Now,
		maxPort:           maxCNIEphemeralPorts,
		heartbeatInterval: routing.MaxEphemeralTTL / 3,
		ports:             make(map[string]api.CNIPortInfo),
	}
}

// CNIManager returns the daemon's lazily-initialized ephemeral CNI port manager.
func (d *Daemon) CNIManager() api.CNIManager {
	if d == nil {
		return nil
	}
	d.cniMgrOnce.Do(func() {
		d.cniMgr = newDaemonCNIPortManager(d, nil)
	})
	return d.cniMgr
}

func (m *daemonCNIPortManager) AttachPort(ctx context.Context, req api.CNIAttachRequest) (api.CNIPortInfo, error) {
	if m.shuttingDown.Load() {
		return api.CNIPortInfo{}, api.ErrCNIShuttingDown
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()

	if m.shuttingDown.Load() {
		return api.CNIPortInfo{}, api.ErrCNIShuttingDown
	}

	m.mu.Lock()
	prev, exists := m.ports[req.HostIf]
	count := len(m.ports)
	m.mu.Unlock()
	if !exists && count >= m.maxPort {
		return api.CNIPortInfo{}, fmt.Errorf("%w (limit %d)", api.ErrCNICapacityExceeded, m.maxPort)
	}

	if err := m.plumbAttach(ctx, req); err != nil {
		return api.CNIPortInfo{}, err
	}
	if err := m.upsertPodRoute(req); err != nil {
		// Fail closed and roll back dataplane attachment when route programming fails.
		if !exists {
			_ = m.plumbDetach(context.Background(), req.HostIf)
		}
		return api.CNIPortInfo{}, fmt.Errorf("install ephemeral pod route for %s (%s): %w", req.HostIf, req.PodIP, err)
	}
	if exists && (prev.PodIP != req.PodIP || prev.VRF != req.VRF) {
		if err := m.withdrawPodRoute(prev); err != nil {
			slog.Warn("cni: failed to withdraw replaced pod route",
				"host_if", req.HostIf, "old_pod_ip", prev.PodIP, "err", err)
		}
	}

	info := api.CNIPortInfo{
		HostIf:     req.HostIf,
		Mode:       req.Mode,
		PodIP:      req.PodIP,
		Gateway:    req.Gateway,
		Zone:       req.Zone,
		VRF:        req.VRF,
		MemifSock:  req.MemifSock,
		AttachedAt: m.nowFn().UTC(),
	}

	m.mu.Lock()
	m.ports[req.HostIf] = info
	m.mu.Unlock()

	m.ensureRouteHeartbeatLocked()

	slog.Info("cni: attached ephemeral pod port",
		"host_if", info.HostIf,
		"mode", info.Mode,
		"pod_ip", info.PodIP,
		"zone", info.Zone,
		"vrf", info.VRF)
	return info, nil
}

func (m *daemonCNIPortManager) DetachPort(ctx context.Context, hostIf string) (bool, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	info, existed := m.ports[hostIf]
	m.mu.Unlock()

	if err := m.plumbDetach(ctx, hostIf); err != nil {
		return existed, err
	}
	if existed {
		if err := m.withdrawPodRoute(info); err != nil {
			slog.Warn("cni: failed to withdraw ephemeral pod route", "host_if", hostIf, "pod_ip", info.PodIP, "err", err)
		}
		m.mu.Lock()
		delete(m.ports, hostIf)
		m.mu.Unlock()
		slog.Info("cni: detached ephemeral pod port", "host_if", hostIf, "pod_ip", info.PodIP)
	}
	return existed, nil
}

func (m *daemonCNIPortManager) ListPorts() []api.CNIPortInfo {
	m.mu.Lock()
	out := make([]api.CNIPortInfo, 0, len(m.ports))
	for _, p := range m.ports {
		out = append(out, p)
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].HostIf < out[j].HostIf })
	return out
}

func (m *daemonCNIPortManager) BeginShutdown() {
	m.shuttingDown.Store(true)
	m.stopRouteHeartbeatNonBlocking()
}

func (m *daemonCNIPortManager) Close(ctx context.Context, preservePorts bool) error {
	m.shuttingDown.Store(true)
	m.stopRouteHeartbeat()

	m.opMu.Lock()
	defer m.opMu.Unlock()

	if preservePorts {
		return nil
	}

	m.mu.Lock()
	snapshot := make([]api.CNIPortInfo, 0, len(m.ports))
	for _, p := range m.ports {
		snapshot = append(snapshot, p)
	}
	m.mu.Unlock()

	sort.Slice(snapshot, func(i, j int) bool { return snapshot[i].HostIf < snapshot[j].HostIf })
	var errs []error
	for _, p := range snapshot {
		if err := m.plumbDetach(ctx, p.HostIf); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := m.withdrawPodRoute(p); err != nil {
			errs = append(errs, err)
		}
		m.mu.Lock()
		delete(m.ports, p.HostIf)
		m.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (m *daemonCNIPortManager) ensureRouteHeartbeatLocked() {
	if m.ephemeralRIB() == nil {
		return
	}
	m.hbMu.Lock()
	defer m.hbMu.Unlock()
	if m.hbCancel != nil || m.shuttingDown.Load() {
		return
	}
	interval := m.heartbeatInterval
	if interval <= 0 {
		interval = routing.MaxEphemeralTTL / 3
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.hbCancel = cancel
	m.hbDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.mu.Lock()
				active := len(m.ports) > 0
				m.mu.Unlock()
				if !active {
					continue
				}
				if rib := m.ephemeralRIB(); rib != nil {
					if _, err := rib.RegisterSource(cniEphemeralSource, cniEphemeralPref, routing.MaxEphemeralTTL); err != nil {
						slog.Warn("cni: ephemeral RIB heartbeat refresh failed", "err", err)
					}
				}
			}
		}
	}()
}

func (m *daemonCNIPortManager) stopRouteHeartbeatNonBlocking() {
	m.hbMu.Lock()
	cancel := m.hbCancel
	m.hbMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *daemonCNIPortManager) stopRouteHeartbeat() {
	m.hbMu.Lock()
	cancel := m.hbCancel
	done := m.hbDone
	m.hbCancel = nil
	m.hbDone = nil
	m.hbMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func unwrapUserspaceManager(dp any) *dpuserspace.Manager {
	if dp == nil {
		return nil
	}
	if us, ok := dp.(*dpuserspace.Manager); ok {
		return us
	}
	if holder, ok := dp.(interface{ Manager() *dpuserspace.Manager }); ok {
		return holder.Manager()
	}
	unwrapped := dataplane.Unwrap(dp)
	if unwrapped != nil && unwrapped != dp {
		if us, ok := unwrapped.(*dpuserspace.Manager); ok {
			return us
		}
		if holder, ok := unwrapped.(interface{ Manager() *dpuserspace.Manager }); ok {
			return holder.Manager()
		}
	}
	return nil
}

func (m *daemonCNIPortManager) plumbAttach(ctx context.Context, req api.CNIAttachRequest) error {
	if m.plumber != nil {
		return m.plumber.AttachCNIPort(ctx, req)
	}
	if m.d == nil {
		return nil
	}
	dp := m.d.dataplane()
	if dp == nil {
		return nil
	}
	if us := unwrapUserspaceManager(dp); us != nil {
		return us.AttachCNIPort(req.HostIf, req.Mode, req.MemifSock)
	}
	return nil
}

func (m *daemonCNIPortManager) plumbDetach(ctx context.Context, hostIf string) error {
	if m.plumber != nil {
		return m.plumber.DetachCNIPort(ctx, hostIf)
	}
	if m.d == nil {
		return nil
	}
	dp := m.d.dataplane()
	if dp == nil {
		return nil
	}
	if us := unwrapUserspaceManager(dp); us != nil {
		return us.DetachCNIPort(hostIf)
	}
	return nil
}

func (m *daemonCNIPortManager) ephemeralRIB() *routing.EphemeralRIB {
	if m.d == nil || m.d.routing == nil {
		return nil
	}
	rib := m.d.routing.EphemeralRIB()
	if rib == nil || !rib.HasApplier() {
		return nil
	}
	return rib
}

func (m *daemonCNIPortManager) upsertPodRoute(req api.CNIAttachRequest) error {
	rib := m.ephemeralRIB()
	if rib == nil {
		return nil
	}
	addr, err := netip.ParseAddr(req.PodIP)
	if err != nil {
		return err
	}
	addr = addr.Unmap()
	hostPfx := netip.PrefixFrom(addr, addr.BitLen())
	if _, err := rib.RegisterSource(cniEphemeralSource, cniEphemeralPref, routing.MaxEphemeralTTL); err != nil {
		return err
	}
	_, err = rib.UpsertRoutes(cniEphemeralSource, []routing.EphemeralRoute{{
		Prefix: hostPfx,
		Table:  req.VRF,
		NextHops: []routing.EphemeralNextHop{{
			Interface: req.HostIf,
		}},
	}})
	return err
}

func (m *daemonCNIPortManager) withdrawPodRoute(info api.CNIPortInfo) error {
	rib := m.ephemeralRIB()
	if rib == nil {
		return nil
	}
	addr, err := netip.ParseAddr(info.PodIP)
	if err != nil {
		return err
	}
	addr = addr.Unmap()
	hostPfx := netip.PrefixFrom(addr, addr.BitLen())
	if err := rib.DeleteRoute(cniEphemeralSource, info.VRF, hostPfx); err != nil && !errors.Is(err, routing.ErrEphemeralSourceNotFound) {
		return err
	}
	return nil
}

func (d *Daemon) effectiveCNISocketPath() string {
	if d == nil {
		return ""
	}
	sockPath := strings.TrimSpace(d.opts.CNISocket)
	if sockPath == "" {
		sockPath = strings.TrimSpace(os.Getenv("XPF_CNI_SOCKET"))
	}
	return sockPath
}

// startStandaloneCNIUnixSocketIfConfigured starts the CNI Unix REST listener
// when APIAddr is empty (HTTP server disabled) but CNISocket / XPF_CNI_SOCKET
// is explicitly configured (#19808).
func (d *Daemon) startStandaloneCNIUnixSocketIfConfigured(ctx context.Context, eventBuf *logging.EventBuffer, fwdSampler *fwdstatus.Sampler) {
	if d == nil || d.effectiveCNISocketPath() == "" {
		return
	}
	apiCfg := d.apiServerConfig(eventBuf)
	apiCfg.FwdSampler = fwdSampler
	srv := api.NewServer(apiCfg)
	d.startCNIUnixSocketIfConfigured(ctx, srv)
}

// startCNIUnixSocketIfConfigured starts the local AF_UNIX REST listener (for
// cmd/xpf-cni) when XPF_CNI_SOCKET is set in the environment or configured on
// Options. Returns immediately with zero overhead when unconfigured.
func (d *Daemon) startCNIUnixSocketIfConfigured(ctx context.Context, srv *api.Server) {
	if d == nil || srv == nil {
		return
	}
	sockPath := d.effectiveCNISocketPath()
	if sockPath == "" {
		return
	}
	ln, err := api.ListenUnix(sockPath)
	if err != nil {
		slog.Warn("cni: failed to bind unix API socket", "socket", sockPath, "err", err)
		return
	}
	uCtx, cancel := context.WithCancel(ctx)
	d.cniUnixMu.Lock()
	d.cniUnixCancel = cancel
	d.cniUnixDone = make(chan struct{})
	done := d.cniUnixDone
	d.cniUnixMu.Unlock()

	slog.Info("cni: listening on unix API socket", "socket", sockPath)
	go func() {
		defer close(done)
		if err := srv.ServeUnixListener(uCtx, ln, sockPath); err != nil {
			slog.Warn("cni: unix API socket server exited with error", "socket", sockPath, "err", err)
		}
	}()
}

func (d *Daemon) beginCNIShutdown() {
	if d == nil {
		return
	}
	if d.cniMgr != nil {
		d.cniMgr.BeginShutdown()
	}
	d.cniUnixMu.Lock()
	cancel := d.cniUnixCancel
	d.cniUnixMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (d *Daemon) hasActiveCNIUnixSocket() bool {
	if d == nil {
		return false
	}
	d.cniUnixMu.Lock()
	active := d.cniUnixCancel != nil || d.cniUnixDone != nil
	d.cniUnixMu.Unlock()
	return active
}

func (d *Daemon) hasActiveCNIManager() bool {
	return d != nil && d.cniMgr != nil
}

func (d *Daemon) stopCNIUnixSocket() {
	if d == nil {
		return
	}
	d.cniUnixMu.Lock()
	cancel := d.cniUnixCancel
	done := d.cniUnixDone
	d.cniUnixCancel = nil
	d.cniUnixDone = nil
	d.cniUnixMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			slog.Warn("shutdown: timed out waiting for CNI unix API listener to exit")
		}
	}
}

func (d *Daemon) stopCNIPorts(preservePorts bool) {
	if d == nil || d.cniMgr == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.cniMgr.Close(ctx, preservePorts); err != nil {
		slog.Warn("shutdown: CNI port manager close returned error", "err", err)
	}
}

func (d *Daemon) stopCNI() {
	d.stopCNIUnixSocket()
	d.stopCNIPorts(false)
}
