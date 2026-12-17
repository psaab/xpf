package dhcprelay

import (
	"context"
	"log/slog"
	"net"
	"time"
)

const (
	dhcpV6RestartInitialBackoff = 10 * time.Millisecond
	dhcpV6RestartMaxBackoff     = startupRetryInterval // 5s cap (#20779)
)

// dhcpV6RestartWaitFn is a package test seam allowing unit tests to observe
// and advance restart backoff without real wall-clock sleeps (#20779).
var dhcpV6RestartWaitFn = waitDHCPV6RestartDelay

func waitDHCPV6RestartDelay(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextDHCPV6RestartBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return dhcpV6RestartInitialBackoff
	}
	next := cur * 2
	if next > dhcpV6RestartMaxBackoff {
		return dhcpV6RestartMaxBackoff
	}
	return next
}

// restart reopens a failed shared DHCPv6 server socket using a prompt initial
// retry followed by generation-cancellable capped exponential backoff (#20779).
// Transition failures and recovery are logged once per episode rather than per
// retry iteration.
func (d *dhcpV6ReplyDispatcher) restart(failed net.PacketConn) net.PacketConn {
	backoff := dhcpV6RestartInitialBackoff
	failures := 0
	for {
		d.mu.Lock()
		if d.server != failed {
			d.mu.Unlock()
			return nil
		}
		if len(d.targets) == 0 {
			d.server = nil
			d.boundVRFIfindex = 0
			d.running = false
			shared := d.shared
			d.shared = nil
			serverCancel := d.serverCancel
			d.serverCtx = nil
			d.serverCancel = nil
			d.mu.Unlock()
			if serverCancel != nil {
				serverCancel()
			}
			if shared != nil {
				_ = shared.Close()
			}
			return nil
		}
		factory := d.newServer
		if factory == nil {
			factory = defaultDHCPV6ServerFactory
		}
		generationCtx := d.serverCtx
		if generationCtx == nil {
			generationCtx = context.Background()
		}
		vrfDev := d.vrfDevice
		if d.shared != nil {
			d.shared.swap(nil)
		}
		d.mu.Unlock()

		nextVRFIdx := d.probeVRFIfindex()
		server, err := factory(generationCtx)
		if err != nil {
			failures++
			if failures == 1 {
				slog.Warn("dhcpv6-relay: shared upstream socket reopen failed; backing off",
					"vrf", vrfDev, "retry_in", backoff, "err", err)
			}
			if !dhcpV6RestartWaitFn(generationCtx, backoff) {
				return nil
			}
			backoff = nextDHCPV6RestartBackoff(backoff)
			continue
		}

		d.mu.Lock()
		if d.server != failed {
			d.mu.Unlock()
			_ = server.Close()
			return nil
		}
		if len(d.targets) == 0 {
			d.server = nil
			d.boundVRFIfindex = 0
			d.running = false
			shared := d.shared
			d.shared = nil
			serverCancel := d.serverCancel
			d.serverCtx = nil
			d.serverCancel = nil
			d.mu.Unlock()
			_ = server.Close()
			if serverCancel != nil {
				serverCancel()
			}
			if shared != nil {
				_ = shared.Close()
			}
			return nil
		}
		d.server = server
		d.boundVRFIfindex = nextVRFIdx
		if d.shared == nil {
			d.shared = &dhcpV6SharedPacketConn{}
		}
		d.shared.swap(server)
		d.running = true
		d.mu.Unlock()
		if failures > 0 {
			slog.Info("dhcpv6-relay: shared upstream socket reopen recovered",
				"vrf", vrfDev, "failed_attempts", failures)
		}
		return server
	}
}
