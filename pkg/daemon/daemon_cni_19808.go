package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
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
	"github.com/vishvananda/netlink"
)

const (
	// maxCNIEphemeralPorts bounds the per-node ephemeral CNI port table.
	maxCNIEphemeralPorts = 4096
	cniEphemeralSource   = "xpf-cni"
	cniEphemeralPref     = 50
)

// CNIPlumber abstracts dataplane port attach/detach so tests and custom
// backends can supply an explicit plumbing implementation (#19808, #20615).
type CNIPlumber interface {
	AttachCNIPort(ctx context.Context, req api.CNIAttachRequest) error
	DetachCNIPort(ctx context.Context, hostIf string) error
}

// cniDataplanePlumber aliases CNIPlumber for internal daemon callers.
type cniDataplanePlumber = CNIPlumber

type daemonCNIPortManager struct {
	d                 *Daemon
	plumber           cniDataplanePlumber
	rib               *routing.EphemeralRIB
	nowFn             func() time.Time
	hostLinkExists    func(api.CNIPortInfo) bool
	hostLinkProbe     func(api.CNIPortInfo) (bool, error)
	statePath         string
	maxPort           int
	heartbeatInterval time.Duration

	// opMu serializes AttachPort/DetachPort/Close mutations so concurrent CNI
	// calls for the same host_if cannot race or interleave rollback state.
	opMu sync.Mutex

	shuttingDown atomic.Bool

	mu             sync.Mutex
	ports          map[string]api.CNIPortInfo
	pendingRestore map[string]api.CNIPortInfo

	hbMu     sync.Mutex
	hbCancel context.CancelFunc
	hbDone   chan struct{}
}

type persistedCNIPortsFile struct {
	Version int               `json:"version"`
	Ports   []api.CNIPortInfo `json:"ports"`
}

func defaultCNIHostLinkProbe(info api.CNIPortInfo) (bool, error) {
	if strings.EqualFold(info.Mode, "memif") {
		if info.MemifSock == "" {
			return false, nil
		}
		_, err := os.Stat(info.MemifSock)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.HostIf == "" {
		return false, nil
	}
	_, err := netlink.LinkByName(info.HostIf)
	if err == nil {
		return true, nil
	}
	if isConfirmedAbsentLinkErr(err) {
		return false, nil
	}
	return false, err
}

func (m *daemonCNIPortManager) probeHostLink(info api.CNIPortInfo) (bool, error) {
	if m.hostLinkProbe != nil {
		return m.hostLinkProbe(info)
	}
	if m.hostLinkExists != nil {
		return m.hostLinkExists(info), nil
	}
	return defaultCNIHostLinkProbe(info)
}

func newDaemonCNIPortManager(d *Daemon, plumber cniDataplanePlumber) *daemonCNIPortManager {
	statePath := ""
	if d != nil {
		statePath = d.effectiveCNIStatePath()
	}
	return &daemonCNIPortManager{
		d:                 d,
		plumber:           plumber,
		nowFn:             time.Now,
		statePath:         statePath,
		maxPort:           maxCNIEphemeralPorts,
		heartbeatInterval: routing.MaxEphemeralTTL / 3,
		ports:             make(map[string]api.CNIPortInfo),
		pendingRestore:    make(map[string]api.CNIPortInfo),
	}
}

// NewCNIManagerWithPlumber constructs a daemon-backed ephemeral CNI port
// manager with an explicit CNIPlumber implementation (#20615). A nil plumber
// fails closed on attach unless d has a loaded, capable dataplane backend.
func NewCNIManagerWithPlumber(d *Daemon, plumber CNIPlumber) api.CNIManager {
	return newDaemonCNIPortManager(d, plumber)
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
	return m.attachPort(ctx, req, true)
}

func (m *daemonCNIPortManager) attachPort(ctx context.Context, req api.CNIAttachRequest, persist bool) (api.CNIPortInfo, error) {
	if m.shuttingDown.Load() {
		return api.CNIPortInfo{}, api.ErrCNIShuttingDown
	}
	// #20037: reject unsupported memif mode before plumbing or route install.
	if strings.EqualFold(strings.TrimSpace(req.Mode), "memif") {
		return api.CNIPortInfo{}, errors.New("cni: memif mode is not supported (external SOCK_SEQPACKET handshake and pod netdev plumbing not implemented, #20037)")
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.attachPortLocked(ctx, req, persist)
}

func (m *daemonCNIPortManager) attachPortLocked(ctx context.Context, req api.CNIAttachRequest, persist bool) (api.CNIPortInfo, error) {
	if m.shuttingDown.Load() {
		return api.CNIPortInfo{}, api.ErrCNIShuttingDown
	}
	if strings.EqualFold(strings.TrimSpace(req.Mode), "memif") {
		return api.CNIPortInfo{}, errors.New("cni: memif mode is not supported (external SOCK_SEQPACKET handshake and pod netdev plumbing not implemented, #20037)")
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
	delete(m.pendingRestore, req.HostIf)
	m.mu.Unlock()

	if persist {
		if err := m.persistPortsLocked(); err != nil {
			slog.Warn("cni: failed to persist attached port state", "host_if", info.HostIf, "err", err)
		}
	}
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
	_, wasPending := m.pendingRestore[hostIf]
	m.mu.Unlock()

	if err := m.plumbDetach(ctx, hostIf); err != nil {
		return existed || wasPending, err
	}
	if existed || wasPending {
		if existed {
			if err := m.withdrawPodRoute(info); err != nil {
				slog.Warn("cni: failed to withdraw ephemeral pod route", "host_if", hostIf, "pod_ip", info.PodIP, "err", err)
			}
		}
		m.mu.Lock()
		delete(m.ports, hostIf)
		delete(m.pendingRestore, hostIf)
		m.mu.Unlock()
		if err := m.persistPortsLocked(); err != nil {
			slog.Warn("cni: failed to persist detached port state", "host_if", hostIf, "err", err)
		}
		slog.Info("cni: detached ephemeral pod port", "host_if", hostIf, "pod_ip", info.PodIP)
	}
	return existed || wasPending, nil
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
	m.mu.Lock()
	clear(m.pendingRestore)
	m.mu.Unlock()
	if err := m.persistPortsLocked(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *daemonCNIPortManager) persistPortsLocked() error {
	m.mu.Lock()
	byHost := make(map[string]api.CNIPortInfo, len(m.pendingRestore)+len(m.ports))
	for hostIf, p := range m.pendingRestore {
		byHost[hostIf] = p
	}
	for hostIf, p := range m.ports {
		byHost[hostIf] = p
	}
	m.mu.Unlock()
	snapshot := make([]api.CNIPortInfo, 0, len(byHost))
	for _, p := range byHost {
		snapshot = append(snapshot, p)
	}
	return m.persistPortSliceLocked(snapshot)
}

func (m *daemonCNIPortManager) persistPortSliceLocked(snapshot []api.CNIPortInfo) error {
	if m == nil || m.statePath == "" {
		return nil
	}
	sort.Slice(snapshot, func(i, j int) bool { return snapshot[i].HostIf < snapshot[j].HostIf })
	payload, err := json.Marshal(persistedCNIPortsFile{
		Version: 1,
		Ports:   snapshot,
	})
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.statePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmpPath := m.statePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, m.statePath)
}

// RestorePersistedPorts reloads previously attached CNI pod ports after a
// daemon restart, re-plumbing dataplane attachments and re-programming pod
// ephemeral host routes for every surviving host veth/memif socket while
// pruning pods that disappeared during downtime (#20040).
func (m *daemonCNIPortManager) RestorePersistedPorts(ctx context.Context) error {
	if m == nil || m.statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read persisted CNI ports %q: %w", m.statePath, err)
	}
	var file persistedCNIPortsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return fmt.Errorf("decode persisted CNI ports %q: %w", m.statePath, err)
	}
	// #20767/#20768: seed m.pendingRestore with every non-live persisted port
	// BEFORE entering the restore loop so:
	//  - a concurrent AttachPort rewriting cni-ports.json merges not-yet-restored
	//    ports instead of truncating them from disk;
	//  - a concurrent DetachPort removes the entry from m.pendingRestore so
	//    restore skips it instead of resurrecting it;
	//  - a concurrent Close(ctx, false) sets shuttingDown and clears
	//    m.pendingRestore, causing restore to abort without rewriting disk.
	m.opMu.Lock()
	if m.shuttingDown.Load() {
		m.opMu.Unlock()
		return nil
	}
	m.mu.Lock()
	if m.pendingRestore == nil {
		m.pendingRestore = make(map[string]api.CNIPortInfo, len(file.Ports))
	}
	for _, p := range file.Ports {
		if _, live := m.ports[p.HostIf]; !live {
			m.pendingRestore[p.HostIf] = p
		}
	}
	m.mu.Unlock()
	m.opMu.Unlock()

	var (
		errs     []error
		restored int
		pruned   int
	)
	for _, p := range file.Ports {
		m.opMu.Lock()
		if m.shuttingDown.Load() {
			m.opMu.Unlock()
			return errors.Join(errs...)
		}
		m.mu.Lock()
		_, stillPending := m.pendingRestore[p.HostIf]
		_, alreadyLive := m.ports[p.HostIf]
		m.mu.Unlock()
		m.opMu.Unlock()
		if !stillPending || alreadyLive {
			continue
		}

		exists, probeErr := m.probeHostLink(p)

		m.opMu.Lock()
		if m.shuttingDown.Load() {
			m.opMu.Unlock()
			return errors.Join(errs...)
		}
		m.mu.Lock()
		_, stillPending = m.pendingRestore[p.HostIf]
		_, alreadyLive = m.ports[p.HostIf]
		if !stillPending || alreadyLive {
			m.mu.Unlock()
			m.opMu.Unlock()
			continue
		}
		if probeErr != nil {
			// #20768: an inconclusive host-link probe must NOT prune a surviving
			// pod from cni-ports.json; keep it in pendingRestore and report a
			// partial restore failure so a later restart or CHECK can recover it.
			m.mu.Unlock()
			m.opMu.Unlock()
			errs = append(errs, fmt.Errorf("probe CNI host link %s (%s): %w", p.HostIf, p.PodIP, probeErr))
			slog.Warn("cni: inconclusive host link probe on startup; retaining persisted port for retry",
				"host_if", p.HostIf, "pod_ip", p.PodIP, "err", probeErr)
			continue
		}
		if !exists {
			delete(m.pendingRestore, p.HostIf)
			m.mu.Unlock()
			m.opMu.Unlock()
			pruned++
			slog.Info("cni: pruning vanished persisted pod port on startup",
				"host_if", p.HostIf, "pod_ip", p.PodIP)
			continue
		}
		m.mu.Unlock()

		req := api.CNIAttachRequest{
			HostIf:    p.HostIf,
			Mode:      p.Mode,
			PodIP:     p.PodIP,
			Gateway:   p.Gateway,
			Zone:      p.Zone,
			VRF:       p.VRF,
			MemifSock: p.MemifSock,
		}
		// Do not rewrite cni-ports.json inside the loop so a mid-restore crash
		// or transient attach failure never erases surviving pods from disk (#20040).
		// On success attachPortLocked promotes p into m.ports and removes it from
		// m.pendingRestore; on failure p stays in m.pendingRestore.
		_, attachErr := m.attachPortLocked(ctx, req, false)
		m.opMu.Unlock()
		if attachErr != nil {
			errs = append(errs, fmt.Errorf("restore CNI port %s (%s): %w", p.HostIf, p.PodIP, attachErr))
			continue
		}
		restored++
	}
	m.opMu.Lock()
	var persistErr error
	if !m.shuttingDown.Load() {
		persistErr = m.persistPortsLocked()
	}
	m.opMu.Unlock()
	if persistErr != nil {
		errs = append(errs, persistErr)
	}
	if restored > 0 || pruned > 0 {
		slog.Info("cni: reconciled persisted pod ports on startup",
			"restored", restored, "pruned", pruned)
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
		return fmt.Errorf("cni: dataplane not initialized; refusing attach of %q (#20615)", req.HostIf)
	}
	dp := m.d.dataplane()
	if dp == nil {
		return fmt.Errorf("cni: dataplane not loaded; refusing attach of %q (#20615)", req.HostIf)
	}
	if loader, ok := dp.(interface{ IsLoaded() bool }); ok && !loader.IsLoaded() {
		return fmt.Errorf("cni: dataplane not loaded; refusing attach of %q (#20615)", req.HostIf)
	}
	if us := unwrapUserspaceManager(dp); us != nil {
		// #19980: userspace-dp's PktIo runtime does not yet forward AF_PACKET
		// pod RX frames into the worker pipeline or serve gateway ARP/ND for
		// attached pods. Refuse ADD fail-closed instead of reporting success
		// for a pod whose traffic would be blackholed.
		_ = us
		return fmt.Errorf("cni: userspace dataplane CNI veth forwarding and gateway ARP/ND are not wired; refusing attach of %q to avoid blackholed pod traffic (#19980)", req.HostIf)
	}
	return nil
}

// CNICapabilities advertises live CNI attach capability so the Kubernetes
// DaemonSet readiness probe and conflist publisher never activate an
// unsupported veth provider (#20622).
func (m *daemonCNIPortManager) CNICapabilities() api.CNICapabilities {
	if m == nil {
		return api.CNICapabilities{
			Ready:          false,
			SupportedModes: []string{},
			Reason:         "cni port manager not initialized",
		}
	}
	if m.shuttingDown.Load() {
		return api.CNICapabilities{
			Ready:          false,
			SupportedModes: []string{},
			Reason:         api.ErrCNIShuttingDown.Error(),
		}
	}
	if m.plumber != nil {
		return api.CNICapabilities{
			Ready:          true,
			SupportedModes: []string{"veth"},
		}
	}
	if m.d == nil {
		return api.CNICapabilities{
			Ready:          false,
			SupportedModes: []string{},
			Reason:         "dataplane not initialized",
		}
	}
	dp := m.d.dataplane()
	if dp == nil {
		return api.CNICapabilities{
			Ready:          false,
			SupportedModes: []string{},
			Reason:         "dataplane not loaded",
		}
	}
	if loader, ok := dp.(interface{ IsLoaded() bool }); ok && !loader.IsLoaded() {
		return api.CNICapabilities{
			Ready:          false,
			SupportedModes: []string{},
			Reason:         "dataplane not loaded",
		}
	}
	if unwrapUserspaceManager(dp) != nil {
		return api.CNICapabilities{
			Ready:          false,
			SupportedModes: []string{},
			Reason:         "userspace dataplane CNI veth forwarding and gateway ARP/ND are not wired (#19980)",
		}
	}
	return api.CNICapabilities{
		Ready:          true,
		SupportedModes: []string{"veth"},
	}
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
	if m.rib != nil {
		if !m.rib.HasApplier() {
			return nil
		}
		return m.rib
	}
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

func (d *Daemon) effectiveCNIStatePath() string {
	if d == nil {
		return ""
	}
	if p := strings.TrimSpace(d.opts.CNIStatePath); p != "" {
		return p
	}
	if sock := d.effectiveCNISocketPath(); sock != "" {
		return filepath.Join(filepath.Dir(sock), "cni-ports.json")
	}
	return ""
}

func (d *Daemon) restoreCNIPortsIfConfigured(ctx context.Context) error {
	if d == nil || d.effectiveCNIStatePath() == "" {
		return nil
	}
	mgr, ok := d.CNIManager().(*daemonCNIPortManager)
	if !ok || mgr == nil {
		return nil
	}
	return mgr.RestorePersistedPorts(ctx)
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
	if err := d.restoreCNIPortsIfConfigured(ctx); err != nil {
		slog.Warn("cni: partial error restoring persisted pod ports at startup", "err", err)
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
