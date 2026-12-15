package routing

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type migratingFDBBackend19879 struct {
	mu             sync.Mutex
	targets        map[uint32]EVPNLocalFDBTarget
	fdb            map[int]map[[6]byte]EVPNLocalFDBEntry
	failWithdrawIf map[int]error // LocalIfindex -> error to inject on WithdrawLocalMAC
	vanishedIf     map[int]bool  // simulates ENODEV (idempotent completion)
}

func newMigratingFDBBackend19879(target EVPNLocalFDBTarget) *migratingFDBBackend19879 {
	return &migratingFDBBackend19879{
		targets: map[uint32]EVPNLocalFDBTarget{target.VNI: target},
		fdb: map[int]map[[6]byte]EVPNLocalFDBEntry{
			target.LocalIfindex: make(map[[6]byte]EVPNLocalFDBEntry),
		},
		failWithdrawIf: make(map[int]error),
		vanishedIf:     make(map[int]bool),
	}
}

func (b *migratingFDBBackend19879) ResolveTargets(_ context.Context, _ []EVPNLocalExportDomain) (map[uint32]EVPNLocalFDBTarget, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[uint32]EVPNLocalFDBTarget, len(b.targets))
	for k, v := range b.targets {
		out[k] = v
	}
	return out, nil
}

func (b *migratingFDBBackend19879) ListBridgeFDB(_ context.Context) ([]EVPNLocalFDBEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []EVPNLocalFDBEntry
	for _, m := range b.fdb {
		for _, e := range m {
			out = append(out, e)
		}
	}
	return out, nil
}

func (b *migratingFDBBackend19879) ProgramLocalMAC(_ context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fdb[target.LocalIfindex] == nil {
		b.fdb[target.LocalIfindex] = make(map[[6]byte]EVPNLocalFDBEntry)
	}
	b.fdb[target.LocalIfindex][mac] = EVPNLocalFDBEntry{
		LinkIndex: target.LocalIfindex,
		MAC:       mac,
		Flags:     0,
		State:     unix.NUD_NOARP,
	}
	return nil
}

func (b *migratingFDBBackend19879) WithdrawLocalMAC(_ context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.vanishedIf[target.LocalIfindex] {
		delete(b.fdb, target.LocalIfindex)
		return nil // mirrors NetlinkEVPNLocalFDBBackend ENODEV handling
	}
	if err := b.failWithdrawIf[target.LocalIfindex]; err != nil {
		return err
	}
	if m := b.fdb[target.LocalIfindex]; m != nil {
		delete(m, mac)
	}
	return nil
}

// #19879: When an active EVPN VNI migrates directly from port A to port B and
// withdrawing MAC X from still-live port A fails transiently with EBUSY, the
// exporter must retain {A, X} independently of B's active record, retry and
// remove X from A on the next healthy pass while preserving B's entries, and
// finish cleanly if an old port vanishes (ENODEV).
func TestEVPNTargetMigrationRetainsFailedOldPortWithdrawalsForRetry19879(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)
	macX := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x01}
	macY := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x02}
	strX := formatMAC19809(macX)
	strY := formatMAC19809(macY)

	targetA := EVPNLocalFDBTarget{VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100-a", DedicatedPort: true}
	targetB := EVPNLocalFDBTarget{VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 103, LocalPortName: "bdl10100-b", DedicatedPort: true}
	targetC := EVPNLocalFDBTarget{VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 104, LocalPortName: "bdl10100-c", DedicatedPort: true}

	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: strX}},
	}
	backend := newMigratingFDBBackend19879(targetA)

	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(int) bool { return true }, nil)
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// 1. Export X onto port A.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("initial ExportOnce(A): %v", err)
	}
	if _, ok := backend.fdb[102][macX]; !ok {
		t.Fatalf("expected X programmed on port A")
	}

	// 2. Migrate A -> B while dropping X and adding Y, injecting EBUSY on A's withdrawal.
	backend.mu.Lock()
	backend.targets[10100] = targetB
	backend.fdb[103] = make(map[[6]byte]EVPNLocalFDBEntry)
	backend.failWithdrawIf[102] = errors.New("netlink EBUSY")
	backend.mu.Unlock()
	src.setRows([]EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: strY}}, nil)

	if err := exp.ExportOnce(context.Background()); err == nil {
		t.Fatalf("expected error from failed A withdrawal during A->B migration")
	}
	backend.mu.Lock()
	_, xStillOnA := backend.fdb[102][macX]
	_, yOnB := backend.fdb[103][macY]
	backend.mu.Unlock()
	if !xStillOnA || !yOnB {
		t.Fatalf("post-migration state unexpected: xStillOnA=%v yOnB=%v", xStillOnA, yOnB)
	}

	// 3. Clear EBUSY and run a healthy pass -> X MUST be removed from A, Y preserved on B!
	backend.mu.Lock()
	delete(backend.failWithdrawIf, 102)
	backend.mu.Unlock()
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("recovery ExportOnce: %v", err)
	}
	backend.mu.Lock()
	_, xStillOnA = backend.fdb[102][macX]
	_, yOnB = backend.fdb[103][macY]
	backend.mu.Unlock()
	if xStillOnA {
		t.Fatalf("stale MAC X was NEVER retired from old port A after recovery")
	}
	if !yOnB {
		t.Fatalf("active MAC Y on new port B was disturbed during old-port cleanup")
	}

	// 4. Migrate B -> C where old port B vanished (ENODEV) -> completes cleanly with zero pending debt!
	backend.mu.Lock()
	backend.targets[10100] = targetC
	backend.fdb[104] = make(map[[6]byte]EVPNLocalFDBEntry)
	backend.vanishedIf[103] = true
	backend.mu.Unlock()
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("vanished-old-port migration ExportOnce: %v", err)
	}
	exp.mu.Lock()
	pendingCount := len(exp.pendingRetire)
	exp.mu.Unlock()
	if pendingCount != 0 {
		t.Fatalf("expected 0 pending retirements after vanished old port, got %d", pendingCount)
	}
}

// #19878 / #19879: On a fallback bridge port (DedicatedPort == false), if an
// exporter-created MAC migrates A -> B with a failed withdrawal on A (EBUSY),
// loop suppression must keep covering the pending old-port MAC, returning
// B -> A must reclaim delete ownership of that MAC rather than downgrading it
// to foreign observed, and subsequent aging must cleanly withdraw it while
// keeping any genuinely foreign static MAC untouched.
func TestEVPNFallbackPortMigrationReturnReclaimsOwnershipAndSuppressesLoops19879(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)
	macX := [6]byte{0x02, 0x22, 0x33, 0x44, 0x55, 0x01}
	macForeign := [6]byte{0x02, 0x22, 0x33, 0x44, 0x55, 0xfe}
	strX := formatMAC19809(macX)

	targetA := EVPNLocalFDBTarget{VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "eth-a", DedicatedPort: false}
	targetB := EVPNLocalFDBTarget{VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 103, LocalPortName: "eth-b", DedicatedPort: false}

	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: strX}},
	}
	backend := newMigratingFDBBackend19879(targetA)
	// Pre-install a genuinely foreign static row on fallback port A.
	backend.fdb[102][macForeign] = EVPNLocalFDBEntry{
		LinkIndex: 102,
		MAC:       macForeign,
		Flags:     0,
		State:     unix.NUD_NOARP,
	}

	var notifyMu sync.Mutex
	var lastNotified map[uint32]map[string]bool
	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(int) bool { return true }, func(byVNI map[uint32]map[string]bool) {
		notifyMu.Lock()
		lastNotified = byVNI
		notifyMu.Unlock()
	})
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// 1. Export X onto fallback port A (exporter-created -> owned).
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("export X on A: %v", err)
	}
	if got := exp.ExportedSnapshot()[10100]; len(got) != 1 || got[0] != strX {
		t.Fatalf("expected X owned on A, got %v", got)
	}

	// 2. Migrate A -> B while dropping X and failing A's withdrawal with EBUSY.
	backend.mu.Lock()
	backend.targets[10100] = targetB
	backend.fdb[103] = make(map[[6]byte]EVPNLocalFDBEntry)
	backend.failWithdrawIf[102] = errors.New("netlink EBUSY")
	backend.mu.Unlock()
	src.setRows(nil, nil)

	if err := exp.ExportOnce(context.Background()); err == nil {
		t.Fatalf("expected EBUSY error withdrawing X from A during A->B migration")
	}
	// While X is still pending withdrawal on A, loop suppression MUST keep X suppressed.
	notifyMu.Lock()
	suppressedDuringPending := lastNotified[10100][strX]
	notifyMu.Unlock()
	if !suppressedDuringPending {
		t.Fatalf("pending old-port withdrawal X dropped from loop-suppression set: %v", lastNotified)
	}

	// 3. Migrate back B -> A while X is wanted again and A's withdrawal is still EBUSY
	//    (so X is already in have[X] on A AND in pendingRetire). Exporter MUST reclaim
	//    delete ownership of X (NOT treat it as a foreign static row).
	backend.mu.Lock()
	backend.targets[10100] = targetA
	backend.mu.Unlock()
	src.setRows([]EVPNLocalMAC{{BridgeDomain: "bd100", VNI: 10100, MAC: strX}}, nil)

	_ = exp.ExportOnce(context.Background())
	if got := exp.ExportedSnapshot()[10100]; len(got) != 1 || got[0] != strX {
		t.Fatalf("fallback B->A return lost delete ownership of exporter-created X: %v", got)
	}
	exp.mu.Lock()
	pendingAfterReturn := len(exp.pendingRetire)
	exp.mu.Unlock()
	if pendingAfterReturn != 0 {
		t.Fatalf("expected pendingRetire cleared after reclaiming X on A, got %d", pendingAfterReturn)
	}

	// 4. Clear EBUSY and age out X -> X MUST be withdrawn from A while foreign static F survives!
	backend.mu.Lock()
	delete(backend.failWithdrawIf, 102)
	backend.mu.Unlock()
	src.setRows(nil, nil)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("age-out ExportOnce: %v", err)
	}
	backend.mu.Lock()
	_, xStillOnA := backend.fdb[102][macX]
	_, foreignOnA := backend.fdb[102][macForeign]
	backend.mu.Unlock()
	if xStillOnA {
		t.Fatalf("reclaimed exporter-created MAC X was leaked on fallback port A after aging")
	}
	if !foreignOnA {
		t.Fatalf("genuinely foreign static MAC on fallback port A was erroneously deleted")
	}
}
