package cluster

import (
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestReconcilePeerEpochStateConcurrentUpdateConfigRace20458 pins the #20458
// data race fix: StartHeartbeat snapshots accepted keys, releases m.mu.RLock,
// and calls reconcilePeerEpochState while UpdateConfig concurrently mutates
// controlAuthKeySetDigest under m.mu.Lock.
//
// Fail-on-revert: reading m.controlAuthKeySetDigest directly in
// reconcilePeerEpochState without synchronization triggers Go's -race detector
// between heartbeat_epoch_persist.go and group_state.go.
func TestReconcilePeerEpochStateConcurrentUpdateConfigRace20458(t *testing.T) {
	t.Cleanup(SetStateDirForTesting(t.TempDir()))
	m := NewManager(0, 1)

	k1 := "psk-alpha-20458"
	k2 := "psk-beta-20458"
	cfgK1 := &config.ClusterConfig{ControlLinkAuthKey: config.NewSecret(k1)}
	cfgK2 := &config.ClusterConfig{ControlLinkAuthKey: config.NewSecret(k2)}
	cfgUnkeyed := &config.ClusterConfig{}

	m.UpdateConfig(cfgK1)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			switch i % 3 {
			case 0:
				m.UpdateConfig(cfgK1)
			case 1:
				m.UpdateConfig(cfgUnkeyed)
			case 2:
				m.UpdateConfig(cfgK2)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 120; i++ {
			// Exact StartHeartbeat reconcile prologue: snapshot keys under
			// m.mu.RLock, release m.mu, then call reconcilePeerEpochState.
			m.mu.RLock()
			keys := m.controlLinkAcceptedKeysLocked()
			m.mu.RUnlock()
			if len(keys) > 0 {
				var additional []byte
				if len(keys) > 1 {
					additional = keys[1]
				}
				m.reconcilePeerEpochState(controlAuthKeySetDigest(keys[0], additional))
			}
		}
	}()

	wg.Wait()

	// Stale reconcile after transitioning to unkeyed must not reinstall the
	// retired digest into hbAuth.
	m.UpdateConfig(cfgUnkeyed)
	d1 := controlAuthKeySetDigest([]byte(k1), nil)
	m.reconcilePeerEpochState(d1)
	m.hbAuth.mu.Lock()
	gotDigest := m.hbAuth.peerEpochKeySetDigest
	m.hbAuth.mu.Unlock()
	if gotDigest != "" {
		t.Fatalf("#20458: stale reconcile after unkeyed UpdateConfig installed digest %q, want empty", gotDigest)
	}
}
