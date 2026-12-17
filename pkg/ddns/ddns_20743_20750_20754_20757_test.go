package ddns

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestSurfaceARemovedScopeAndOrphanPreserveLastConfirmedPublished20743 verifies #20743:
// a pending renumber A->B whose scope is removed or orphaned must report last
// confirmed address A (never unconfirmed desired B) in StatusViews, a first-ever
// pending publication must report blank "", and confirmed renumber reports B.
func TestSurfaceARemovedScopeAndOrphanPreserveLastConfirmedPublished20743(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "iface-ddns.json")
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }

	const fqdn = "wan.example.net"
	const addrA = "203.0.113.5"
	const addrB = "198.51.100.9"
	sc := surfaceAScope(fqdn, FamilyV4, 0)

	// 1. Confirmed A, then crash mid-renumber A->B leaving {AddrText=B, PriorAddrText=A, PublishPending=true}.
	m1 := newSurfaceAManagerForTesting(statePath, newFakeUpdater(), clock)
	if err := m1.Reconcile(t.Context(), []SurfaceAScope{sc}, fixedObserver(addrA), nil, nil); err != nil {
		t.Fatalf("publish A: %v", err)
	}
	now = now.Add(time.Hour)
	crashPending5334(t, statePath, []SurfaceAScope{sc}, fixedObserver(addrB), clock)

	// Query with scope removed BEFORE withdrawal: must show withdraw-pending with Published=A.
	mRemoved := newSurfaceAManagerForTesting(statePath, newFakeUpdater(), clock)
	views := mRemoved.StatusViews(nil)
	if len(views) != 1 {
		t.Fatalf("removed-scope views = %d (%+v), want 1", len(views), views)
	}
	if views[0].State != SurfaceAStateWithdrawPending || views[0].Published != addrA {
		t.Fatalf("removed-scope view = {State:%q Published:%q}, want {%q, %q}",
			views[0].State, views[0].Published, SurfaceAStateWithdrawPending, addrA)
	}

	// Orphan row for a pending record must also record/display last confirmed A.
	mRemoved.mu.Lock()
	owned := mRemoved.state.all()[0]
	mRemoved.noteOrphan(owned, "", "provider removed", now)
	mRemoved.mu.Unlock()
	orphanViews := mRemoved.StatusViews(nil)
	if len(orphanViews) != 1 || orphanViews[0].State != SurfaceAStateOrphaned || orphanViews[0].Published != addrA {
		t.Fatalf("orphan view = %+v, want State=%q Published=%q", orphanViews, SurfaceAStateOrphaned, addrA)
	}

	// 2. First-ever pending publish (PriorAddrText=="") must display "" when removed or orphaned.
	firstPath := filepath.Join(dir, "first-pending.json")
	crashPending5334(t, firstPath, []SurfaceAScope{sc}, fixedObserver(addrB), clock)
	mFirst := newSurfaceAManagerForTesting(firstPath, newFakeUpdater(), clock)
	firstViews := mFirst.StatusViews(nil)
	if len(firstViews) != 1 || firstViews[0].Published != "" {
		t.Fatalf("first-ever pending removed view = %+v, want Published=\"\"", firstViews)
	}

	// 3. Confirmed renumber to B displays B.
	mConfirm := newSurfaceAManagerForTesting(statePath, newFakeUpdater(), clock)
	if err := mConfirm.Reconcile(t.Context(), []SurfaceAScope{sc}, fixedObserver(addrB), nil, nil); err != nil {
		t.Fatalf("confirm B: %v", err)
	}
	confirmedViews := mConfirm.StatusViews(nil)
	if len(confirmedViews) != 1 || confirmedViews[0].Published != addrB {
		t.Fatalf("confirmed B removed view = %+v, want Published=%q", confirmedViews, addrB)
	}
}

// TestBackendChangeRetriesFailedOldEndpointWithdrawal20750 verifies #20750:
// on an in-process A->B update-server change, if A's first delete fails
// transiently, the next reconcile under B must still retain A's proven backend,
// retry A's delete, and then publish at B with zero deletes sent to B.
// Retains the conservative post-restart orphan safeguard when no history exists.
type scriptedUpdater20750 struct {
	*fakeUpdater
	onUpsert func(LeaseDNSRecord) error
	onDelete func(LeaseDNSRecord) error
}

func (s *scriptedUpdater20750) UpsertLease(ctx context.Context, rec LeaseDNSRecord) error {
	if s.onUpsert != nil {
		if err := s.onUpsert(rec); err != nil {
			return err
		}
	}
	return s.fakeUpdater.UpsertLease(ctx, rec)
}

func (s *scriptedUpdater20750) DeleteLease(ctx context.Context, rec LeaseDNSRecord) error {
	if s.onDelete != nil {
		if err := s.onDelete(rec); err != nil {
			return err
		}
	}
	return s.fakeUpdater.DeleteLease(ctx, rec)
}

func TestBackendChangeRetriesFailedOldEndpointWithdrawal20750(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ddns-20750.json")
	updABase := newFakeUpdater()
	updB := newFakeUpdater()
	failNextADelete := true
	updA := &scriptedUpdater20750{
		fakeUpdater: updABase,
		onDelete: func(LeaseDNSRecord) error {
			if failNextADelete {
				failNextADelete = false
				return errors.New("transient A timeout")
			}
			return nil
		},
	}

	leases := []Lease{
		leaseV4("10.0.1.5", "cid:aa", "host1"),
		leaseV4("10.0.1.6", "cid:bb", "host2"),
	}
	m := NewManagerForTesting(
		func(string, int, time.Time) ([]Lease, error) { return leases, nil },
		nopUpdater{},
		statePath,
		filepath.Join(dir, "leases4"),
		"",
		"node0",
		time.Now,
		func(c *config.DHCPDynamicDNSConfig) (DNSUpdater, error) {
			if c == nil || c.UpdateServer == "" {
				return nopUpdater{}, nil
			}
			switch c.UpdateServer {
			case "192.0.2.1:53":
				return updA, nil
			case "192.0.2.2:53":
				return updB, nil
			default:
				return nopUpdater{}, nil
			}
		},
	)

	cfgFor := func(server string) *config.DHCPServerConfig {
		return &config.DHCPServerConfig{
			DynamicDNS: &config.DHCPDynamicDNSConfig{
				Enabled:         true,
				Backend:         "rfc2136",
				Domain:          "lan.example",
				RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: server},
				TTLSeconds:      300,
			},
		}
	}

	// Pass 1: publish both leases at A.
	if err := m.Reconcile(context.Background(), cfgFor("192.0.2.1:53")); err != nil {
		t.Fatalf("pass 1 at A: %v", err)
	}
	if len(updA.upsertNames()) != 2 {
		t.Fatalf("pass 1 A upserts = %v, want 2", updA.upsertNames())
	}

	// Pass 2: switch to B. First A delete fails transiently; second A delete succeeds and publishes on B.
	err := m.Reconcile(context.Background(), cfgFor("192.0.2.2:53"))
	if err == nil {
		t.Fatal("pass 2 expected transient A delete error, got nil")
	}
	if got := len(updB.deleteNames()); got != 0 {
		t.Fatalf("pass 2 sent %d deletes to B, want 0", got)
	}
	if got := len(updB.upsertNames()); got != 1 {
		t.Fatalf("pass 2 B upserts = %d (mixed lease), want 1", got)
	}

	// Pass 3: unchanged B config retries the remaining failed A delete, then publishes at B.
	if err := m.Reconcile(context.Background(), cfgFor("192.0.2.2:53")); err != nil {
		t.Fatalf("pass 3 retry under B failed: %v", err)
	}
	if got := len(updB.deleteNames()); got != 0 {
		t.Fatalf("pass 3 sent %d deletes to B, want 0", got)
	}
	if got := len(updB.upsertNames()); got != 2 {
		t.Fatalf("pass 3 total B upserts = %d, want 2", got)
	}
	if m.Stats().OrphanedBackendChange != 0 {
		t.Fatalf("OrphanedBackendChange = %d, want 0", m.Stats().OrphanedBackendChange)
	}
	// Retained backend for A must be pruned once all A records are cleaned up.
	m.mu.Lock()
	remainingBackends := len(m.withdrawBackends[0])
	m.mu.Unlock()
	if remainingBackends != 0 {
		t.Fatalf("retained withdrawBackends[v4] = %d, want 0 after A cleanup completed", remainingBackends)
	}

	// Control: post-restart manager with no in-process history must still orphan-alarm on B->C.
	updC := newFakeUpdater()
	mRestart := NewManagerForTesting(
		func(string, int, time.Time) ([]Lease, error) { return leases, nil },
		nopUpdater{},
		statePath,
		filepath.Join(dir, "leases4"),
		"",
		"node0",
		time.Now,
		func(c *config.DHCPDynamicDNSConfig) (DNSUpdater, error) {
			if c != nil && c.UpdateServer == "192.0.2.3:53" {
				return updC, nil
			}
			return nopUpdater{}, nil
		},
	)
	if err := mRestart.Reconcile(context.Background(), cfgFor("192.0.2.3:53")); err != nil {
		t.Fatalf("restart reconcile: %v", err)
	}
	if mRestart.Stats().OrphanedBackendChange == 0 {
		t.Fatal("restart control expected OrphanedBackendChange > 0 when old backend history is absent")
	}
	if len(updC.deleteNames()) != 0 || len(updC.upsertNames()) != 0 {
		t.Fatalf("restart control wrongly touched C: deletes=%v upserts=%v", updC.deleteNames(), updC.upsertNames())
	}
}

// TestWithdrawAnchorNeverPublishesNewLeasesWithoutServer20754 verifies #20754:
// after publishing at A and clearing update-server while keeping DDNS enabled,
// a newly issued lease must NOT be upserted to retired A or stored with an
// empty fingerprint, expiring the original lease still withdraws via A, and
// later configuring B resumes normal publication.
func TestWithdrawAnchorNeverPublishesNewLeasesWithoutServer20754(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ddns-20754.json")
	updA := newFakeUpdater()
	updB := newFakeUpdater()

	var leases []Lease
	m := NewManagerForTesting(
		func(string, int, time.Time) ([]Lease, error) { return leases, nil },
		nopUpdater{},
		statePath,
		filepath.Join(dir, "leases4"),
		"",
		"node0",
		time.Now,
		func(c *config.DHCPDynamicDNSConfig) (DNSUpdater, error) {
			if c == nil || c.UpdateServer == "" {
				return nopUpdater{}, nil
			}
			switch c.UpdateServer {
			case "192.0.2.10:53":
				return updA, nil
			case "192.0.2.20:53":
				return updB, nil
			default:
				return nopUpdater{}, nil
			}
		},
	)
	cfgFor := func(server string) *config.DHCPServerConfig {
		return &config.DHCPServerConfig{
			DynamicDNS: &config.DHCPDynamicDNSConfig{
				Enabled:         true,
				Backend:         "rfc2136",
				Domain:          "lan.example",
				RFC2136Endpoint: config.RFC2136Endpoint{UpdateServer: server},
				TTLSeconds:      300,
			},
		}
	}

	l1 := leaseV4("10.0.2.1", "cid:1", "one")
	l2 := leaseV4("10.0.2.2", "cid:2", "two")

	// 1. Publish lease 1 at A.
	leases = []Lease{l1}
	if err := m.Reconcile(context.Background(), cfgFor("192.0.2.10:53")); err != nil {
		t.Fatalf("publish at A: %v", err)
	}
	if len(updA.upsertNames()) != 1 {
		t.Fatalf("initial A upserts = %v, want 1", updA.upsertNames())
	}

	// 2. Remove update-server (DDNS still enabled) and issue new lease 2.
	leases = []Lease{l1, l2}
	if err := m.Reconcile(context.Background(), cfgFor("")); err != nil {
		t.Fatalf("serverless reconcile: %v", err)
	}
	if len(updA.upsertNames()) != 1 {
		t.Fatalf("serverless reconcile wrongly upserted new lease to retired A: %v", updA.upsertNames())
	}
	if m.Stats().OwnedRecords != 1 {
		t.Fatalf("serverless reconcile recorded ownership for new lease: OwnedRecords=%d, want 1", m.Stats().OwnedRecords)
	}

	// 3. Expire lease 1 while serverless: original lease 1 must still withdraw through A.
	leases = []Lease{l2}
	if err := m.Reconcile(context.Background(), cfgFor("")); err != nil {
		t.Fatalf("expire lease 1 while serverless: %v", err)
	}
	if len(updA.deleteNames()) != 1 {
		t.Fatalf("expired original lease did not withdraw via A: deletes=%v", updA.deleteNames())
	}
	if m.Stats().OwnedRecords != 0 {
		t.Fatalf("OwnedRecords after expiry = %d, want 0", m.Stats().OwnedRecords)
	}

	// 4. Configure server B: lease 2 publishes normally on B with B's fingerprint.
	if err := m.Reconcile(context.Background(), cfgFor("192.0.2.20:53")); err != nil {
		t.Fatalf("publish lease 2 at B: %v", err)
	}
	if len(updB.upsertNames()) != 1 {
		t.Fatalf("B upserts = %v, want 1", updB.upsertNames())
	}
	if fp := backendFPOf(t, m, "10.0.2.2"); fp == "" {
		t.Fatal("lease 2 published at B has empty BackendFingerprint")
	}
}

// TestFailedRetryOfPublishedRecordRestoresPriorOwnership20757 verifies #20757:
// a failed forced refresh or PTR retry over an already-published row must
// restore the prior confirmed ownership (both in memory and on disk) so a
// subsequent reload + lease expiry still issues the cleanup delete; a failed
// first-ever publication still creates no owned row.
func TestFailedRetryOfPublishedRecordRestoresPriorOwnership20757(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ddns-20757.json")
	var upsertErr error
	upd := &scriptedUpdater20750{
		fakeUpdater: newFakeUpdater(),
		onUpsert: func(LeaseDNSRecord) error {
			return upsertErr
		},
	}
	lease := leaseV4("10.0.3.5", "cid:5", "retryhost")

	newMgr := func(u DNSUpdater, curLeases *[]Lease) *Manager {
		return NewManagerForTesting(
			func(string, int, time.Time) ([]Lease, error) { return *curLeases, nil },
			u,
			statePath,
			filepath.Join(dir, "leases4"),
			"",
			"node0",
			time.Now,
			nil,
		)
	}

	cfg := &config.DHCPServerConfig{
		DynamicDNS: &config.DHCPDynamicDNSConfig{
			Enabled:    true,
			Backend:    "rfc2136",
			Domain:     "lan.example",
			TTLSeconds: 300,
		},
	}

	// 1. Control: failed first-ever publication leaves zero owned records.
	curLeases := []Lease{lease}
	upsertErr = errors.New("initial forward send failure")
	m := newMgr(upd, &curLeases)
	if err := m.Reconcile(context.Background(), cfg); err == nil {
		t.Fatal("failed first publish returned nil error")
	}
	if m.Stats().OwnedRecords != 0 {
		t.Fatalf("failed first publish left %d owned records, want 0", m.Stats().OwnedRecords)
	}

	// 2. Publish cleanly, then force a refresh that fails hard on forward send.
	upsertErr = nil
	if err := m.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("clean publish: %v", err)
	}
	if m.Stats().OwnedRecords != 1 {
		t.Fatalf("clean publish OwnedRecords = %d, want 1", m.Stats().OwnedRecords)
	}

	upsertErr = errors.New("forced refresh forward failure")
	m.ForceRefresh()
	if err := m.Reconcile(context.Background(), cfg); err == nil {
		t.Fatal("forced refresh with injected failure returned nil")
	}
	if m.Stats().OwnedRecords != 1 {
		t.Fatalf("failed forced refresh deleted existing ownership: OwnedRecords=%d, want 1", m.Stats().OwnedRecords)
	}

	// Reload from disk and expire the lease: original cleanup delete MUST fire.
	curLeases = nil
	upsertErr = nil
	mReload := newMgr(upd, &curLeases)
	if err := mReload.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("post-reload expiry reconcile: %v", err)
	}
	if len(upd.deleteNames()) != 1 {
		t.Fatalf("post-reload expiry deletes = %v, want 1", upd.deleteNames())
	}

	// 3. PTRPending retry failure must also restore prior ownership with PTRPending=true.
	curLeases = []Lease{lease}
	var upd2Err error = errDDNSPTRPending
	upd2 := &scriptedUpdater20750{
		fakeUpdater: newFakeUpdater(),
		onUpsert: func(LeaseDNSRecord) error {
			return upd2Err
		},
	}
	mPTR := newMgr(upd2, &curLeases)
	if err := mPTR.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("PTR-pending publish: %v", err)
	}
	if mPTR.Stats().PTRPendingNow != 1 {
		t.Fatalf("expected PTRPendingNow=1, got %d", mPTR.Stats().PTRPendingNow)
	}
	upd2Err = errors.New("PTR retry forward failure")
	if err := mPTR.Reconcile(context.Background(), cfg); err == nil {
		t.Fatal("PTR retry with injected forward failure returned nil")
	}
	if mPTR.Stats().OwnedRecords != 1 || mPTR.Stats().PTRPendingNow != 1 {
		t.Fatalf("after failed PTR retry stats = (owned=%d ptrPending=%d), want (1, 1)",
			mPTR.Stats().OwnedRecords, mPTR.Stats().PTRPendingNow)
	}
}

// TestConflictRefusedOnRetryPreservesConfirmedOwnership20757 verifies #20757
// for the errDDNSConflictRefused arm: a conflict refusal on a first-ever add
// removes the pre-written intent (no phantom ownership), whereas a conflict
// refusal on ForceRefresh or PTRPending retry of an already-published row
// restores prior ownership so lease expiry still withdraws the live DNS record.
func TestConflictRefusedOnRetryPreservesConfirmedOwnership20757(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ddns-20757-conflict.json")
	var upsertErr error
	upd := &scriptedUpdater20750{
		fakeUpdater: newFakeUpdater(),
		onUpsert: func(LeaseDNSRecord) error {
			return upsertErr
		},
	}
	lease := leaseV4("10.0.3.9", "cid:9", "skiphost")
	curLeases := []Lease{lease}

	m := NewManagerForTesting(
		func(string, int, time.Time) ([]Lease, error) { return curLeases, nil },
		upd,
		statePath,
		filepath.Join(dir, "leases4"),
		"",
		"node0",
		time.Now,
		nil,
	)
	cfg := &config.DHCPServerConfig{
		DynamicDNS: &config.DHCPDynamicDNSConfig{
			Enabled:        true,
			Backend:        "rfc2136",
			Domain:         "lan.example",
			TTLSeconds:     300,
			ConflictPolicy: "skip-existing",
		},
	}

	// 1. First-ever add refused due to external conflict: zero owned rows created.
	upsertErr = errDDNSConflictRefused
	if err := m.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("first-ever conflict refusal returned error: %v", err)
	}
	if m.Stats().OwnedRecords != 0 {
		t.Fatalf("first-ever conflict refusal left OwnedRecords=%d, want 0", m.Stats().OwnedRecords)
	}

	// 2. Publish cleanly, then ForceRefresh hits errDDNSConflictRefused: prior
	//    confirmed ownership MUST survive in memory and on disk so expiry deletes it.
	upsertErr = nil
	if err := m.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("clean publish: %v", err)
	}
	if m.Stats().OwnedRecords != 1 {
		t.Fatalf("clean publish OwnedRecords=%d, want 1", m.Stats().OwnedRecords)
	}

	upsertErr = errDDNSConflictRefused
	m.ForceRefresh()
	if err := m.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("ForceRefresh conflict refusal returned error: %v", err)
	}
	if m.Stats().OwnedRecords != 1 {
		t.Fatalf("ForceRefresh conflict refusal destroyed confirmed ownership: OwnedRecords=%d, want 1", m.Stats().OwnedRecords)
	}

	// Reload from disk and expire the lease: withdrawal MUST still fire.
	curLeases = nil
	upsertErr = nil
	mReload := NewManagerForTesting(
		func(string, int, time.Time) ([]Lease, error) { return curLeases, nil },
		upd,
		statePath,
		filepath.Join(dir, "leases4"),
		"",
		"node0",
		time.Now,
		nil,
	)
	if err := mReload.Reconcile(context.Background(), cfg); err != nil {
		t.Fatalf("post-reload expiry reconcile: %v", err)
	}
	if len(upd.deleteNames()) != 1 {
		t.Fatalf("post-reload expiry deletes = %v, want 1", upd.deleteNames())
	}
}
