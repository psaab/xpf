package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

const (
	interfaceLinkSnapshotDebounce     = 150 * time.Millisecond
	interfaceLinkSnapshotRetryBackoff = 30 * time.Second
)

func (d *Daemon) interfaceLinkSnapshotManager() *dpuserspace.Manager {
	if d == nil {
		return nil
	}
	provider, ok := d.dataplane().(interface{ Manager() *dpuserspace.Manager })
	if !ok {
		return nil
	}
	return provider.Manager()
}

// InterfaceLinkSnapshotPending reports whether a link-triggered snapshot
// refresh or its FIB-generation invalidation failed and is awaiting retry.
func (d *Daemon) InterfaceLinkSnapshotPending() bool {
	return d != nil && d.interfaceLinkSnapshotPending.Load()
}

// queueInterfaceLinkSnapshotRefresh coalesces RTNL events to the newest
// relevant interface name. The manager checks against desired config, not
// retained published rows, so a row dropped while its device is absent remains
// eligible for a later NEWLINK.
func (d *Daemon) queueInterfaceLinkSnapshotRefresh(wake chan string, linuxName string) {
	if wake == nil || linuxName == "" {
		return
	}
	manager := d.interfaceLinkSnapshotManager()
	if manager == nil || !manager.InterfaceLinkNameRelevant(linuxName) {
		return
	}
	wakeInterfaceLinkSnapshot(wake, linuxName)
}

// wakeInterfaceLinkSnapshot is the lock-free coalescing send: it replaces a
// pending name with linuxName and never blocks. It takes no lock, so a caller
// holding its own mutex (the #18573 direct-VIP reconcile runs under
// directVIPMu) can wake the refresher without nesting the userspace manager's
// m.mu inside it. It does NOT check relevance, and the caller must: the
// refresher keeps only the newest name, and an irrelevant one publishes
// nothing yet clears the retry debt, displacing a pending relevant refresh.
// Lock-free callers use dpuserspace.ConfiguredInterfaceLinkName on their own
// config snapshot.
func wakeInterfaceLinkSnapshot(wake chan string, linuxName string) {
	if wake == nil || linuxName == "" {
		return
	}
	select {
	case wake <- linuxName:
		return
	default:
	}
	select {
	case <-wake:
	default:
	}
	select {
	case wake <- linuxName:
	default:
	}
}

func (d *Daemon) queueInterfaceLinkSnapshotResync(wake chan string) {
	manager := d.interfaceLinkSnapshotManager()
	if manager == nil {
		return
	}
	d.queueInterfaceLinkSnapshotRefresh(wake, manager.InterfaceLinkRefreshTriggerName())
}

// interfaceLinkSnapshotRefreshLoop is single-flight. RTNL churn restarts the
// quiet-period debounce; publication errors stay owed and retry on one slow
// timer instead of requiring another event or starting a goroutine per event.
func (d *Daemon) interfaceLinkSnapshotRefreshLoop(ctx context.Context, wake <-chan string) {
	for {
		var linuxName string
		select {
		case <-ctx.Done():
			return
		case linuxName = <-wake:
		}
		if linuxName == "" {
			continue
		}
		var ready bool
		linuxName, ready = debounceInterfaceLinkSnapshot(ctx, wake, linuxName, interfaceLinkSnapshotDebounce)
		if !ready {
			return
		}
		for {
			_, err := d.refreshInterfaceRowsForLink(ctx, linuxName)
			// Cancellation means the worker is leaving, not that its retry debt
			// converged. An acquire rejected by ctx must not look successful.
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				d.interfaceLinkSnapshotPending.Store(false)
				break
			}
			d.interfaceLinkSnapshotPending.Store(true)
			slog.Warn("userspace: interface-link snapshot refresh failed; retaining retry debt",
				"linux_name", linuxName, "err", err)
			timer := time.NewTimer(interfaceLinkSnapshotRetryBackoff)
			retry := false
			for !retry {
				select {
				case <-ctx.Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					return
				case nextName := <-wake:
					if nextName != "" {
						linuxName = nextName
					}
				case <-timer.C:
					retry = true
				}
			}
		}
	}
}

func debounceInterfaceLinkSnapshot(ctx context.Context, wake <-chan string, linuxName string, delay time.Duration) (string, bool) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", false
		case nextName := <-wake:
			if nextName != "" {
				linuxName = nextName
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(delay)
		case <-timer.C:
			return linuxName, true
		}
	}
}

// refreshIngressFoldClosures rebuilds and reinstalls the #7095/#12075 fold
// closures from the CURRENT kernel interface table after a link-triggered
// snapshot refresh (#15263 B05-02). buildIngressFoldResolver (receive side,
// Manager) and buildIngressFoldFn (send side, SessionSync) capture
// net.Interfaces() once per config apply; RefreshInterfaceRowsForLink
// rebuilds the Manager's snapshot rows when a member netdev is recreated
// without a commit (VF reset, re-probe) but never rebuilt the closures, so
// the receive side kept resolving a peer fold to the dead ifindex (and the
// importer installed the session with owner RG 0) and the send side
// degraded to fold 0 until the next commit.
//
// The caller holds applySem (refreshInterfaceRowsForLink via
// beginBackgroundApply), so this cannot interleave with a config apply's
// own closure installation. buildZoneFoldRGMap is config-derived (no
// ifindex state), so it cannot go stale; it is reinstalled anyway so the
// SessionSync ownership snapshot stays one coherent generation.
// Manager.SetIngressFoldResolver and SessionSync.InstallZoneOwnership are each
// internally locked; a session-sync object replaced after the nil check is
// seeded from the applied config by its constructor, so no stale closure
// can survive on the live object.
//
// #18374: most link refreshes are link-STATE events (carrier, flags) that
// leave the ifindex->name table and the config unchanged, so the rebuilt
// closures are content-equal and InstallZoneOwnership keeps the generation —
// an em0 refresh no longer voids a cold-prime bulk's reconcile. A recreated
// netdev (the #15263 case) changes the table and still advances it.
// listIfaces nil reads the live kernel table; tests inject one.
func (d *Daemon) refreshIngressFoldClosures(cfg *config.Config, resolver func(*config.Config) func(uint32) (uint32, uint16, bool), listIfaces func() ([]net.Interface, error)) {
	if cfg == nil {
		return
	}
	if resolver == nil {
		resolver = buildIngressFoldResolver
	}
	if mgr := d.interfaceLinkSnapshotManager(); mgr != nil {
		mgr.SetIngressFoldResolver(resolver(cfg))
	}
	if ss := d.getSessionSync(); ss != nil {
		ss.InstallZoneOwnership(d.zoneOwnershipInstall(cfg, buildZoneRGMap(cfg, buildZoneIDs(cfg)), listIfaces))
	}
}

func (d *Daemon) refreshInterfaceRowsForLink(ctx context.Context, linuxName string) (bool, error) {
	permit, ok := d.beginBackgroundApplyLock(ctx, "interface-link-snapshot-refresh")
	if !ok {
		return false, nil
	}
	defer permit.Release()
	if ctx != nil && ctx.Err() != nil {
		return false, nil
	}
	if d.store == nil {
		return false, nil
	}
	cfg := d.store.ActiveConfig()
	if cfg == nil {
		return false, nil
	}
	manager := d.interfaceLinkSnapshotManager()
	if manager == nil {
		return false, nil
	}
	published, err := manager.RefreshInterfaceRowsForLink(cfg, linuxName)
	if err != nil {
		return false, err
	}
	// #15263 (B05-02): the link refresh may have published rows carrying a
	// recreated netdev's NEW ifindex (or deduped to no publish). Either way
	// the fold closures captured at the last commit still name the dead
	// ifindex, so rebuild and reinstall them from the live interface table
	// now — the acceptance is that the stale row equals the rebuilt row
	// without a commit. This runs before the FIB bump so a bump failure
	// (retried via pendingFIBBump) never leaves refreshed rows behind stale
	// closures, and it also runs on the dedup path because the closures can
	// be stale even when the snapshot content is unchanged.
	d.refreshIngressFoldClosures(cfg, nil, nil)
	// #20164 (X04-F2): re-push the forwarding-groups program after interface
	// rows refresh so recreated policy attach-interfaces and group members
	// re-resolve their new ifindexes without waiting for a commit.
	if mgr := d.fwdMgr.Load(); mgr != nil {
		mgr.RepushProgram()
	}
	if len(cfg.AEBondSpecsForLocalNode()) > 0 {
		// Propagate live ae* member carrier transitions to userspace-dp LACP
		// state machine without requiring a config commit (#20932).
		_ = d.syncPktIOBonds(cfg)
	}
	if published {
		d.pendingFIBBump = true
	}
	if !published && !d.pendingFIBBump {
		return false, nil
	}
	if _, err := manager.BumpFIBGeneration(); err != nil {
		d.pendingFIBBump = true
		return false, fmt.Errorf("bump FIB generation after interface-link refresh: %w", err)
	}
	d.pendingFIBBump = false
	return published, nil
}
