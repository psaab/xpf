package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/config"
)

func TestBMPListenerBindRetriesOnBackoffAndRGNudge20179(t *testing.T) {
	// 1. Failed initial bind (e.g. absent VIP at boot) retries automatically on
	// bounded backoff and binds once the address becomes available with ZERO new commits.
	t.Run("automatic_backoff_retry", func(t *testing.T) {
		var vipAvailable atomic.Bool
		var attempts atomic.Int32
		d := &Daemon{
			bmpRetryInterval: 20 * time.Millisecond,
			bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
				attempts.Add(1)
				if !vipAvailable.Load() {
					return nil, errors.New("bind: cannot assign requested address")
				}
				cfg.Listen = "127.0.0.1:0"
				return bmp.Listen(cfg)
			},
		}
		defer d.stopBMP()

		cfg := &config.Config{
			RoutingOptions: config.RoutingOptionsConfig{
				BMP: &config.BMPConfig{
					Listen: "198.51.100.1:11019",
					Allow:  []string{"127.0.0.0/8"},
				},
			},
		}
		d.reconcileBMPAndForwarding(cfg)
		st := d.bmpStatus(false, 0)
		if !st.Configured || st.Error == "" {
			t.Fatalf("expected recorded bind error after initial failure, got %+v", st)
		}

		// Make VIP available WITHOUT calling reconcileBMPAndForwarding again.
		vipAvailable.Store(true)
		deadline := time.After(3 * time.Second)
		for {
			cur := d.bmpStatus(false, 0)
			if cur.Configured && cur.Error == "" && cur.Listen != "" && attempts.Load() >= 2 {
				break
			}
			select {
			case <-time.After(15 * time.Millisecond):
			case <-deadline:
				t.Fatalf("BMP listener did not auto-bind after VIP became available; attempts=%d status=%+v", attempts.Load(), d.bmpStatus(false, 0))
			}
		}
	})

	// 2. RG promotion nudge (scheduleBMPHAReconcile) triggers immediate bind
	// without waiting for the backoff timer or any new commit.
	t.Run("rg_transition_nudge_binds_immediately", func(t *testing.T) {
		var vipAvailable atomic.Bool
		var attempts atomic.Int32
		d := &Daemon{
			bmpRetryInterval: time.Hour, // timer will NOT fire during this test
			bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
				attempts.Add(1)
				if !vipAvailable.Load() {
					return nil, errors.New("bind: cannot assign requested address")
				}
				cfg.Listen = "127.0.0.1:0"
				return bmp.Listen(cfg)
			},
		}
		defer d.stopBMP()

		cfg := &config.Config{
			RoutingOptions: config.RoutingOptionsConfig{
				BMP: &config.BMPConfig{
					Listen: "198.51.100.2:11019",
					Allow:  []string{"127.0.0.0/8"},
				},
			},
		}
		d.reconcileBMPAndForwarding(cfg)
		if d.bmpStatus(false, 0).Error == "" {
			t.Fatal("expected initial bind failure")
		}

		// Simulate RG promotion adding the VIP and calling scheduleBMPHAReconcile.
		vipAvailable.Store(true)
		d.scheduleBMPHAReconcile()

		deadline := time.After(3 * time.Second)
		for {
			cur := d.bmpStatus(false, 0)
			if cur.Configured && cur.Error == "" && attempts.Load() == 2 {
				break
			}
			select {
			case <-time.After(15 * time.Millisecond):
			case <-deadline:
				t.Fatalf("RG nudge did not bind BMP listener immediately; attempts=%d status=%+v", attempts.Load(), d.bmpStatus(false, 0))
			}
		}
	})

	// 3. Removing BMP from config cancels the pending retry loop cleanly.
	t.Run("config_removal_stops_retry", func(t *testing.T) {
		d := &Daemon{
			bmpRetryInterval: time.Hour,
			bmpListenFn: func(bmp.Config) (*bmp.Server, error) {
				return nil, errors.New("bind: cannot assign requested address")
			},
		}
		defer d.stopBMP()

		d.reconcileBMPAndForwarding(&config.Config{
			RoutingOptions: config.RoutingOptionsConfig{
				BMP: &config.BMPConfig{Listen: "198.51.100.3:11019", Allow: []string{"127.0.0.0/8"}},
			},
		})
		d.reconcileBMPAndForwarding(&config.Config{})
		if st := d.bmpStatus(false, 0); st.Configured || st.Error != "" {
			t.Fatalf("expected cleared BMP status after config removal, got %+v", st)
		}
	})

	// 4. Stale retry blocked on bmpReconcileMu must NOT resurrect a deleted BMP
	// config or clobber a newly updated live listener (#20179).
	t.Run("stale_retry_cannot_resurrect_or_clobber_newer_gen", func(t *testing.T) {
		var calls atomic.Int32
		d := &Daemon{
			bmpRetryInterval: time.Hour,
			bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
				if calls.Add(1) == 1 {
					return nil, errors.New("bind: cannot assign requested address")
				}
				cfg.Listen = "127.0.0.1:0"
				return bmp.Listen(cfg)
			},
		}
		defer d.stopBMP()

		d.reconcileBMPAndForwarding(&config.Config{
			RoutingOptions: config.RoutingOptionsConfig{
				BMP: &config.BMPConfig{Listen: "198.51.100.4:11019", Allow: []string{"127.0.0.0/8"}},
			},
		})
		d.bmpMu.Lock()
		staleGen := d.bmpGen
		d.bmpMu.Unlock()

		// Hold bmpReconcileMu while launching a stale retry with staleGen, then
		// delete BMP config (or update it to a new live listener) and release.
		d.bmpReconcileMu.Lock()
		retryDone := make(chan struct{})
		go func() {
			defer close(retryDone)
			d.retryBMPListenerBind(context.Background(), staleGen)
		}()
		// Advance generation & clear config cleanly while retry is queued on bmpReconcileMu.
		d.bmpMu.Lock()
		d.bmpGen++
		d.bmpCfg = nil
		d.bmpErr = ""
		cancel, _ := d.stopBMPRetryLoopLocked()
		d.bmpMu.Unlock()
		if cancel != nil {
			cancel()
		}
		d.bmpReconcileMu.Unlock()

		select {
		case <-retryDone:
		case <-time.After(2 * time.Second):
			t.Fatal("stale retry goroutine did not exit")
		}
		if st := d.bmpStatus(false, 0); st.Configured || st.Error != "" || calls.Load() != 1 {
			t.Fatalf("stale retry resurrected deleted BMP config: calls=%d status=%+v", calls.Load(), st)
		}

		// Now bind a live listener at a newer generation and invoke a stale retry
		// from staleGen again: the live listener must remain untouched.
		d.reconcileBMPAndForwarding(&config.Config{
			RoutingOptions: config.RoutingOptionsConfig{
				BMP: &config.BMPConfig{Listen: "127.0.0.1:0", Allow: []string{"127.0.0.0/8"}},
			},
		})
		beforeCalls := calls.Load()
		d.retryBMPListenerBind(context.Background(), staleGen)
		if calls.Load() != beforeCalls {
			t.Fatalf("stale retry re-bound over live BMP listener: before=%d after=%d", beforeCalls, calls.Load())
		}
		if st := d.bmpStatus(false, 0); !st.Configured || st.Error != "" {
			t.Fatalf("live BMP listener disturbed by stale retry: %+v", st)
		}
	})
}
