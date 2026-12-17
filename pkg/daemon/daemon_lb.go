package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

type lbAgentImportBatch struct {
	snap       lb.AgentSyncSnapshot
	receivedAt time.Time
}

type lbUserspaceDP interface {
	SyncLB(lb.Program) error
	LBStats() (*lb.DataplaneStats, error)
}

func (d *Daemon) lbDataplane() lbUserspaceDP {
	dp := d.dataplane()
	if dp == nil {
		return nil
	}
	if u, ok := dp.(lbUserspaceDP); ok {
		return u
	}
	return nil
}

func (d *Daemon) pushLBProgram(prog lb.Program) error {
	udp := d.lbDataplane()
	if udp == nil {
		return nil
	}
	if err := udp.SyncLB(prog); err != nil {
		slog.Warn("load-balancer: failed to sync program to userspace-dp", "err", err)
		return err
	}
	return nil
}

func (d *Daemon) readLBStats() (*lb.DataplaneStats, error) {
	udp := d.lbDataplane()
	if udp == nil {
		return nil, errors.New("load-balancer dataplane unavailable")
	}
	return udp.LBStats()
}

func (d *Daemon) resolveLBIfIndex(ifname string) int32 {
	if ifname == "" {
		return 0
	}
	if cfg := d.store.ActiveConfig(); cfg != nil {
		ifname = cfg.ResolveKernelIfName(ifname)
	}
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return 0
	}
	return int32(iface.Index)
}

// reconcileLB applies committed `services load-balancer` VIP config to the
// health-agent manager and pushes the effective program to userspace-dp.
func (d *Daemon) reconcileLB(cfg *config.Config) {
	if d.lb == nil || cfg == nil {
		return
	}
	if err := d.lb.SetConfig(cfg.Services.LoadBalancer); err != nil {
		slog.Warn("load-balancer: failed to apply config", "err", err)
	}
	// SetConfig commits m.cfg even when the initial dataplane push returns a
	// transient error; still reconcile cached K8s backends so the effective
	// program converges as soon as push succeeds (#20168).
	d.reconcileK8sServiceBackendsForLB()
}

func (d *Daemon) lbState() lb.StateSnapshot {
	if d.lb == nil {
		if cfg := d.store.ActiveConfig(); cfg != nil {
			return lb.StateFromConfig(cfg.Services.LoadBalancer)
		}
		return lb.StateSnapshot{}
	}
	return d.lb.State()
}

func (d *Daemon) lbAgents() []lb.AgentInfo {
	if d.lb == nil {
		return nil
	}
	return d.lb.Agents()
}

// ensureLBAgentSyncLoop starts the single background LB peer-replication worker
// that owns both outgoing local exports (guaranteeing monotonic wire sequence
// numbers with latest lb.Manager state) and incoming peer imports (keeping
// SessionSync.receiveLoop free of lb.Manager.mu and userspace-dp IPC) (#20174).
func (d *Daemon) ensureLBAgentSyncLoop() (chan lbAgentImportBatch, chan struct{}) {
	d.lbSyncMu.Lock()
	defer d.lbSyncMu.Unlock()
	if d.lbAgentImportCh == nil {
		d.lbAgentImportCh = make(chan lbAgentImportBatch, 1)
	}
	if d.lbAgentSendNudgeCh == nil {
		d.lbAgentSendNudgeCh = make(chan struct{}, 1)
	}
	if d.lbSyncCancel == nil && !d.lbSyncShuttingDown.Load() {
		parent := d.daemonCtx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		done := make(chan struct{})
		d.lbSyncCancel = cancel
		d.lbSyncDone = done
		importCh := d.lbAgentImportCh
		nudgeCh := d.lbAgentSendNudgeCh
		go d.runLBAgentSyncLoop(ctx, done, importCh, nudgeCh)
	}
	return d.lbAgentImportCh, d.lbAgentSendNudgeCh
}

func (d *Daemon) runLBAgentSyncLoop(
	ctx context.Context,
	done chan struct{},
	importCh <-chan lbAgentImportBatch,
	nudgeCh <-chan struct{},
) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case batch := <-importCh:
			if d.lbSyncShuttingDown.Load() || d.lb == nil {
				continue
			}
			if err := d.lb.ImportPeerAgentStateAt(batch.snap, batch.receivedAt); err != nil {
				slog.Warn("load-balancer: failed to import peer health-agent state", "err", err)
			}
		case <-nudgeCh:
			if d.lbSyncShuttingDown.Load() {
				continue
			}
			d.sendLatestLocalLBAgentsToPeer()
		}
	}
}

func (d *Daemon) stopLBAgentPeerSync() {
	if d == nil {
		return
	}
	d.lbSyncShuttingDown.Store(true)
	if ss := d.getSessionSync(); ss != nil {
		ss.ResetLBAgentPeerState()
	}
	d.lbSyncMu.Lock()
	cancel := d.lbSyncCancel
	done := d.lbSyncDone
	d.lbSyncCancel = nil
	d.lbSyncDone = nil
	d.lbSyncMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// wireLBAgentPeerSyncCallbacks connects the local LB health-agent manager to
// the HA SessionSync channel so agent registrations, backend drains, and
// withdrawals replicate asynchronously to the standby peer with their original
// remaining lease deadlines without blocking SessionSync.receiveLoop (#20174).
func (d *Daemon) wireLBAgentPeerSyncCallbacks(ss *cluster.SessionSync) {
	if d == nil || ss == nil || d.lb == nil {
		return
	}
	importCh, _ := d.ensureLBAgentSyncLoop()
	assembler := lb.NewAgentSyncAssembler()
	ss.SetOnLBAgentPeerDisconnected(assembler.Reset)
	d.lb.SetOnAgentStateNotify(func() {
		d.syncLocalLBAgentsToPeer()
	})
	ss.OnLBAgentStateReceived = func(raw []byte) error {
		var snap lb.AgentSyncSnapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return err
		}
		assembled, recvAt, complete, err := assembler.Add(snap, time.Now())
		if err != nil {
			return err
		}
		if !complete || d.lbSyncShuttingDown.Load() {
			return nil
		}
		batch := lbAgentImportBatch{
			snap:       assembled,
			receivedAt: recvAt,
		}
		select {
		case importCh <- batch:
		default:
			select {
			case <-importCh:
			default:
			}
			select {
			case importCh <- batch:
			default:
			}
		}
		return nil
	}
}

// sendLatestLocalLBAgentsToPeer runs exclusively on the single LB sync worker
// goroutine so exported snapshots and SessionSync wire sequence numbers are
// strictly monotonic with latest lb.Manager state. Empty full-set snapshots are
// always transmitted so peers immediately clear vanished replicated agents (#20174).
func (d *Daemon) sendLatestLocalLBAgentsToPeer() {
	if d == nil || d.lb == nil {
		return
	}
	ss := d.getSessionSync()
	if ss == nil {
		return
	}
	snap := d.lb.ExportLocalAgentState()
	frames, err := lb.MarshalAgentSyncFrames(snap, cluster.MaxLBAgentSyncFramePayload)
	if err != nil {
		slog.Warn("load-balancer: failed to encode health-agent sync snapshot", "err", err)
		return
	}
	if !ss.QueueLBAgentStateFrames(frames) && ss.IsConnected() {
		slog.Warn("load-balancer: failed to queue health-agent sync snapshot frames", "parts", len(frames))
	}
}

func (d *Daemon) syncLocalLBAgentsToPeer() {
	if d == nil || d.lb == nil || d.lbSyncShuttingDown.Load() {
		return
	}
	_, nudgeCh := d.ensureLBAgentSyncLoop()
	select {
	case nudgeCh <- struct{}{}:
	default:
	}
}
