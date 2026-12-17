package dataplane

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
)

type sessionStoreTestDP struct {
	DataPlane
	v4           map[SessionKey]SessionValue
	v6           map[SessionKeyV6]SessionValueV6
	pnat         *PersistentNATTable
	failSetV4    map[SessionKey]error
	failSetV6    map[SessionKeyV6]error
	failDelV4    map[SessionKey]error
	failDelV6    map[SessionKeyV6]error
	batchDelV4   int
	batchDelV6   int
	forceGetMiss bool
}

func (m *sessionStoreTestDP) IterateSessions(fn func(SessionKey, SessionValue) bool) error {
	for key, val := range m.v4 {
		if !fn(key, val) {
			break
		}
	}
	return nil
}

func (m *sessionStoreTestDP) BatchIterateSessions(fn func(SessionKey, SessionValue) bool) error {
	return m.IterateSessions(fn)
}

func (m *sessionStoreTestDP) IterateSessionsV6(fn func(SessionKeyV6, SessionValueV6) bool) error {
	for key, val := range m.v6 {
		if !fn(key, val) {
			break
		}
	}
	return nil
}

func (m *sessionStoreTestDP) BatchIterateSessionsV6(fn func(SessionKeyV6, SessionValueV6) bool) error {
	return m.IterateSessionsV6(fn)
}

func (m *sessionStoreTestDP) GetSessionV4(key SessionKey) (SessionValue, error) {
	if m.forceGetMiss {
		return SessionValue{}, ebpf.ErrKeyNotExist
	}
	if val, ok := m.v4[key]; ok {
		return val, nil
	}
	return SessionValue{}, ebpf.ErrKeyNotExist
}

func (m *sessionStoreTestDP) GetSessionV6(key SessionKeyV6) (SessionValueV6, error) {
	if m.forceGetMiss {
		return SessionValueV6{}, ebpf.ErrKeyNotExist
	}
	if val, ok := m.v6[key]; ok {
		return val, nil
	}
	return SessionValueV6{}, ebpf.ErrKeyNotExist
}

func (m *sessionStoreTestDP) SetSessionV4(key SessionKey, val SessionValue) error {
	if err, ok := m.failSetV4[key]; ok {
		return err
	}
	if m.v4 == nil {
		m.v4 = make(map[SessionKey]SessionValue)
	}
	m.v4[key] = val
	return nil
}

func (m *sessionStoreTestDP) SetSessionV6(key SessionKeyV6, val SessionValueV6) error {
	if err, ok := m.failSetV6[key]; ok {
		return err
	}
	if m.v6 == nil {
		m.v6 = make(map[SessionKeyV6]SessionValueV6)
	}
	m.v6[key] = val
	return nil
}

func (m *sessionStoreTestDP) DeleteSession(key SessionKey) error {
	if err, ok := m.failDelV4[key]; ok {
		return err
	}
	delete(m.v4, key)
	return nil
}

func (m *sessionStoreTestDP) DeleteSessionV6(key SessionKeyV6) error {
	if err, ok := m.failDelV6[key]; ok {
		return err
	}
	delete(m.v6, key)
	return nil
}

func (m *sessionStoreTestDP) BatchDeleteSessions(keys []SessionKey) (int, error) {
	m.batchDelV4++
	for i, key := range keys {
		if err := m.DeleteSession(key); err != nil {
			return i, err
		}
	}
	return len(keys), nil
}

func (m *sessionStoreTestDP) BatchDeleteSessionsV6(keys []SessionKeyV6) (int, error) {
	m.batchDelV6++
	for i, key := range keys {
		if err := m.DeleteSessionV6(key); err != nil {
			return i, err
		}
	}
	return len(keys), nil
}

func (m *sessionStoreTestDP) GetPersistentNAT() *PersistentNATTable { return m.pnat }

func TestPutClusterSyncedV4RollsBackForwardWhenReverseInstallFails(t *testing.T) {
	forward := SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 0, 1},
		DstIP:    [4]byte{10, 0, 0, 2},
		SrcPort:  1234,
		DstPort:  80,
	}
	reverse := SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 0, 2},
		DstIP:    [4]byte{10, 0, 0, 1},
		SrcPort:  80,
		DstPort:  1234,
	}
	reverseErr := errors.New("reverse install failed")
	dp := &sessionStoreTestDP{
		v4:        map[SessionKey]SessionValue{},
		failSetV4: map[SessionKey]error{reverse: reverseErr},
	}
	store := NewDataPlaneSessionStore(dp)

	err := store.PutClusterSyncedV4(forward, SessionValue{
		State:      SessStateEstablished,
		ReverseKey: reverse,
	})
	if !errors.Is(err, reverseErr) {
		t.Fatalf("PutClusterSyncedV4 error = %v, want reverse error", err)
	}
	if _, ok := dp.v4[forward]; ok {
		t.Fatal("forward session remained after reverse install failure")
	}
	if _, ok := dp.v4[reverse]; ok {
		t.Fatal("reverse session unexpectedly installed")
	}
}

func TestPutClusterSyncedV6RollsBackForwardWhenReverseInstallFails(t *testing.T) {
	forward := SessionKeyV6{Protocol: 6, SrcPort: 1234, DstPort: 80}
	forward.SrcIP[15] = 1
	forward.DstIP[15] = 2
	reverse := SessionKeyV6{Protocol: 6, SrcPort: 80, DstPort: 1234}
	reverse.SrcIP[15] = 2
	reverse.DstIP[15] = 1

	reverseErr := errors.New("reverse v6 install failed")
	dp := &sessionStoreTestDP{
		v6:        map[SessionKeyV6]SessionValueV6{},
		failSetV6: map[SessionKeyV6]error{reverse: reverseErr},
	}
	store := NewDataPlaneSessionStore(dp)

	err := store.PutClusterSyncedV6(forward, SessionValueV6{
		State:      SessStateEstablished,
		ReverseKey: reverse,
	})
	if !errors.Is(err, reverseErr) {
		t.Fatalf("PutClusterSyncedV6 error = %v, want reverse error", err)
	}
	if _, ok := dp.v6[forward]; ok {
		t.Fatal("forward v6 session remained after reverse install failure")
	}
	if _, ok := dp.v6[reverse]; ok {
		t.Fatal("reverse v6 session unexpectedly installed")
	}
}

func TestDeleteWithCompanionsV4RemovesReverse(t *testing.T) {
	forward := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 1}, DstIP: [4]byte{10, 0, 0, 2}, SrcPort: 1234, DstPort: 80}
	reverse := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{10, 0, 0, 1}, SrcPort: 80, DstPort: 1234}
	dp := &sessionStoreTestDP{
		v4: map[SessionKey]SessionValue{
			forward: {
				ReverseKey: reverse,
				Flags:      SessFlagSNAT,
				NATSrcIP:   0x0a0200c0,
				NATSrcPort: 40000,
			},
			reverse: {IsReverse: 1},
		},
	}
	store := NewDataPlaneSessionStore(dp)

	if err := store.DeleteWithCompanionsV4(forward, DeleteReasonClusterStale, false); err != nil {
		t.Fatalf("DeleteWithCompanionsV4: %v", err)
	}
	if _, ok := dp.v4[forward]; ok {
		t.Fatal("forward session still present")
	}
	if _, ok := dp.v4[reverse]; ok {
		t.Fatal("reverse session still present")
	}
}

func TestDeleteKnownV4StopsBeforeForwardWhenReverseDeleteFails(t *testing.T) {
	forward := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 1}, DstIP: [4]byte{10, 0, 0, 2}, SrcPort: 1234, DstPort: 80}
	reverse := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{10, 0, 0, 1}, SrcPort: 80, DstPort: 1234}
	val := SessionValue{ReverseKey: reverse}
	reverseErr := errors.New("reverse delete failed")
	dp := &sessionStoreTestDP{
		v4: map[SessionKey]SessionValue{
			forward: val,
			reverse: {IsReverse: 1},
		},
		failDelV4: map[SessionKey]error{reverse: reverseErr},
	}
	store := NewDataPlaneSessionStore(dp)

	err := store.DeleteKnownV4(forward, val, DeleteReasonGCExpired, false)
	if !errors.Is(err, reverseErr) {
		t.Fatalf("DeleteKnownV4 error = %v, want reverse error", err)
	}
	if _, ok := dp.v4[forward]; !ok {
		t.Fatal("forward session was deleted after reverse cleanup failure")
	}
}

func TestDeleteBatchKnownV4UsesBatchSessionDeletes(t *testing.T) {
	const n = sessionDeleteBatchSize + 6
	dp := &sessionStoreTestDP{
		v4: make(map[SessionKey]SessionValue),
	}
	entries := make([]SessionEntryV4, 0, n)
	for i := 0; i < n; i++ {
		forward := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, byte(i + 1)}, DstIP: [4]byte{10, 0, 1, 1}, SrcPort: uint16(1000 + i), DstPort: 80}
		reverse := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 1, 1}, DstIP: [4]byte{10, 0, 0, byte(i + 1)}, SrcPort: 80, DstPort: uint16(1000 + i)}
		val := SessionValue{ReverseKey: reverse}
		dp.v4[forward] = val
		dp.v4[reverse] = SessionValue{IsReverse: 1}
		entries = append(entries, SessionEntryV4{Key: forward, Value: val})
	}
	store := NewDataPlaneSessionStore(dp)

	deleted, err := store.DeleteBatchKnownV4(entries, DeleteReasonGCExpired, false)
	if err != nil {
		t.Fatalf("DeleteBatchKnownV4: %v", err)
	}
	if deleted != n {
		t.Fatalf("deleted = %d, want %d", deleted, n)
	}
	if dp.batchDelV4 != 4 {
		t.Fatalf("BatchDeleteSessions calls = %d, want 4", dp.batchDelV4)
	}
	if len(dp.v4) != 0 {
		t.Fatalf("sessions remaining = %d, want 0", len(dp.v4))
	}
}

func TestDeleteBatchKnownV4ReturnsPartialForwardDeletesOnBatchError(t *testing.T) {
	const n = sessionDeleteBatchSize + 3
	dp := &sessionStoreTestDP{
		v4:        make(map[SessionKey]SessionValue),
		failDelV4: make(map[SessionKey]error),
	}
	entries := make([]SessionEntryV4, 0, n)
	var failKey SessionKey
	for i := 0; i < n; i++ {
		key := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, byte(i + 1)}, DstIP: [4]byte{10, 0, 1, 1}, SrcPort: uint16(1000 + i), DstPort: 80}
		dp.v4[key] = SessionValue{}
		entries = append(entries, SessionEntryV4{Key: key})
		if i == sessionDeleteBatchSize+1 {
			failKey = key
		}
	}
	batchErr := errors.New("batch delete failed")
	dp.failDelV4[failKey] = batchErr
	store := NewDataPlaneSessionStore(dp)

	deleted, err := store.DeleteBatchKnownV4(entries, DeleteReasonGCExpired, false)
	if !errors.Is(err, batchErr) {
		t.Fatalf("DeleteBatchKnownV4 error = %v, want batch error", err)
	}
	wantDeleted := sessionDeleteBatchSize + 1
	if deleted != wantDeleted {
		t.Fatalf("deleted = %d, want %d", deleted, wantDeleted)
	}
	if dp.batchDelV4 != 2 {
		t.Fatalf("BatchDeleteSessions calls = %d, want 2", dp.batchDelV4)
	}
	if _, ok := dp.v4[failKey]; !ok {
		t.Fatal("failed key was deleted despite batch error")
	}
}

func TestDeleteBatchKnownV6ReturnsPartialForwardDeletesOnBatchError(t *testing.T) {
	const n = sessionDeleteBatchSize + 3
	dp := &sessionStoreTestDP{
		v6:        make(map[SessionKeyV6]SessionValueV6),
		failDelV6: make(map[SessionKeyV6]error),
	}
	entries := make([]SessionEntryV6, 0, n)
	var failKey SessionKeyV6
	for i := 0; i < n; i++ {
		key := SessionKeyV6{Protocol: 6, SrcPort: uint16(1000 + i), DstPort: 80}
		key.SrcIP[15] = byte(i + 1)
		key.DstIP[15] = 1
		dp.v6[key] = SessionValueV6{}
		entries = append(entries, SessionEntryV6{Key: key})
		if i == sessionDeleteBatchSize+1 {
			failKey = key
		}
	}
	batchErr := errors.New("batch delete failed")
	dp.failDelV6[failKey] = batchErr
	store := NewDataPlaneSessionStore(dp)

	deleted, err := store.DeleteBatchKnownV6(entries, DeleteReasonGCExpired, false)
	if !errors.Is(err, batchErr) {
		t.Fatalf("DeleteBatchKnownV6 error = %v, want batch error", err)
	}
	wantDeleted := sessionDeleteBatchSize + 1
	if deleted != wantDeleted {
		t.Fatalf("deleted = %d, want %d", deleted, wantDeleted)
	}
	if dp.batchDelV6 != 2 {
		t.Fatalf("BatchDeleteSessionsV6 calls = %d, want 2", dp.batchDelV6)
	}
	if _, ok := dp.v6[failKey]; !ok {
		t.Fatal("failed key was deleted despite batch error")
	}
}

func TestReconcileClusterBulkUsesIteratorValueForCompanionDeleteV4(t *testing.T) {
	forward := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 1}, DstIP: [4]byte{10, 0, 0, 2}, SrcPort: 1234, DstPort: 80}
	reverse := SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 2}, DstIP: [4]byte{10, 0, 0, 1}, SrcPort: 80, DstPort: 1234}
	dp := &sessionStoreTestDP{
		v4: map[SessionKey]SessionValue{
			forward: {
				IngressZone: 2,
				ReverseKey:  reverse,
				Flags:       SessFlagSNAT,
				NATSrcIP:    0x0a0200c0,
				NATSrcPort:  40000,
			},
			reverse: {IsReverse: 1, IngressZone: 2},
		},
		forceGetMiss: true,
	}
	store := NewDataPlaneSessionStore(dp)

	result, err := store.ReconcileClusterBulk(ClusterBulkReconcileInput{
		ReceivedV4:     map[SessionKey]struct{}{},
		ShouldSyncZone: func(zone uint16) bool { return false },
		DeleteReason:   DeleteReasonClusterStale,
	})
	if err != nil {
		t.Fatalf("ReconcileClusterBulk: %v", err)
	}
	if result.DeletedV4 != 1 {
		t.Fatalf("DeletedV4 = %d, want 1", result.DeletedV4)
	}
	if _, ok := dp.v4[forward]; ok {
		t.Fatal("forward session still present")
	}
	if _, ok := dp.v4[reverse]; ok {
		t.Fatal("reverse session still present")
	}
}

func testNetworkOrderPort(hostPort uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], hostPort)
	return binary.NativeEndian.Uint16(b[:])
}

func TestDeleteWithCompanionsV4PreservesPersistentNATBinding(t *testing.T) {
	forward := SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 0, 1},
		DstIP:    [4]byte{10, 0, 0, 2},
		SrcPort:  testNetworkOrderPort(1234),
		DstPort:  testNetworkOrderPort(80),
	}
	reverse := SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 0, 2},
		DstIP:    [4]byte{10, 0, 0, 1},
		SrcPort:  testNetworkOrderPort(80),
		DstPort:  testNetworkOrderPort(1234),
	}
	const natIPU32 = 0x0a0200c0
	var natIPBytes [4]byte
	binary.NativeEndian.PutUint32(natIPBytes[:], natIPU32)
	natIP := netip.AddrFrom4(natIPBytes)

	pnat := NewPersistentNATTable()
	pnat.SetPoolConfig("pool-a", PersistentNATPoolInfo{
		Timeout: time.Hour,
		Permit:  config.PersistentNATPermitAnyRemoteHost,
	})
	pnat.RegisterNATIP(natIP, "pool-a")

	dp := &sessionStoreTestDP{
		v4: map[SessionKey]SessionValue{
			forward: {
				ReverseKey: reverse,
				Flags:      SessFlagSNAT,
				NATSrcIP:   natIPU32,
				NATSrcPort: testNetworkOrderPort(40000),
			},
			reverse: {IsReverse: 1},
		},
		pnat: pnat,
	}
	store := NewDataPlaneSessionStore(dp)

	if err := store.DeleteWithCompanionsV4(forward, DeleteReasonGCExpired, false); err != nil {
		t.Fatalf("DeleteWithCompanionsV4: %v", err)
	}
	binding := pnat.Lookup(netip.AddrFrom4(forward.SrcIP), 1234, "pool-a")
	if binding == nil {
		t.Fatal("persistent NAT binding was not preserved")
	}
	if binding.SrcPort != 1234 || binding.NatIP != natIP || binding.NatPort != 40000 {
		t.Fatalf("binding tuple = %v:%d -> %v:%d, want :1234 -> %v:40000",
			binding.SrcIP, binding.SrcPort, binding.NatIP, binding.NatPort, natIP)
	}
	if binding.Permit != config.PersistentNATPermitAnyRemoteHost || binding.Timeout != time.Hour {
		t.Fatalf("binding pool metadata = permit=%v timeout=%v",
			binding.Permit, binding.Timeout)
	}
}

func TestPreservePersistentNATDecodesNetworkOrderPorts20646(t *testing.T) {
	pnat := NewPersistentNATTable()
	pnat.SetPoolConfig("pool-v4", PersistentNATPoolInfo{
		Timeout: time.Hour,
		Permit:  config.PersistentNATPermitAnyRemoteHost,
	})
	pnat.SetPoolConfig("pool-v6", PersistentNATPoolInfo{
		Timeout: time.Hour,
		Permit:  config.PersistentNATPermitAnyRemoteHost,
	})
	natV4 := netip.MustParseAddr("198.51.100.20")
	natV4Bytes := natV4.As4()
	natV4Raw := binary.NativeEndian.Uint32(natV4Bytes[:])
	pnat.RegisterNATIP(natV4, "pool-v4")

	natV6 := netip.MustParseAddr("2001:db8:2064::20")
	pnat.RegisterNATIP(natV6, "pool-v6")

	store := dataPlaneSessionStore{dp: &sessionStoreTestDP{pnat: pnat}}

	// Network-order bytes 0x9c 0x40 represent host port 40000 (swapped = 16540).
	rawPort40000 := binary.NativeEndian.Uint16([]byte{0x9c, 0x40})
	rawPort51234 := binary.NativeEndian.Uint16([]byte{0xc8, 0x22})
	rawPortSameByte := binary.NativeEndian.Uint16([]byte{0x1f, 0x1f})

	// IPv4 non-palindromic port + same-byte control.
	store.preservePersistentNATV4(
		SessionKey{Protocol: 6, SrcIP: [4]byte{10, 0, 0, 11}, SrcPort: rawPort51234},
		SessionValue{Flags: SessFlagSNAT, NATSrcIP: natV4Raw, NATSrcPort: rawPort40000, RoutingDomain: 7},
	)
	store.preservePersistentNATV4(
		SessionKey{Protocol: 17, SrcIP: [4]byte{10, 0, 0, 12}, SrcPort: rawPortSameByte},
		SessionValue{Flags: SessFlagSNAT, NATSrcIP: natV4Raw, NATSrcPort: rawPortSameByte, RoutingDomain: 7},
	)
	// IPv6 non-palindromic port.
	srcV6 := netip.MustParseAddr("2001:db8:1::11")
	store.preservePersistentNATV6(
		SessionKeyV6{Protocol: 6, SrcIP: srcV6.As16(), SrcPort: rawPort51234},
		SessionValueV6{Flags: SessFlagSNAT, NATSrcIP: natV6.As16(), NATSrcPort: rawPort40000, RoutingDomain: 9},
	)

	b4 := pnat.LookupScoped(netip.MustParseAddr("10.0.0.11"), 51234, "pool-v4", 6, 7)
	if b4 == nil {
		t.Fatal("v4 binding not found at host-order SrcPort 51234")
	}
	if b4.NatPort != 40000 {
		t.Fatalf("v4 binding NatPort = %d, want 40000 (not swapped 16540)", b4.NatPort)
	}
	if swapped := pnat.LookupScoped(netip.MustParseAddr("10.0.0.11"), 0x22c8, "pool-v4", 6, 7); swapped != nil {
		t.Fatalf("v4 binding unexpectedly keyed under byte-swapped SrcPort: %+v", swapped)
	}

	b4Same := pnat.LookupScoped(netip.MustParseAddr("10.0.0.12"), 0x1f1f, "pool-v4", 17, 7)
	if b4Same == nil || b4Same.NatPort != 0x1f1f {
		t.Fatalf("v4 same-byte control binding = %+v, want NatPort 0x1f1f", b4Same)
	}

	b6 := pnat.LookupScoped(srcV6, 51234, "pool-v6", 6, 9)
	if b6 == nil {
		t.Fatal("v6 binding not found at host-order SrcPort 51234")
	}
	if b6.NatPort != 40000 {
		t.Fatalf("v6 binding NatPort = %d, want 40000 (not swapped 16540)", b6.NatPort)
	}
}

func TestDataPlaneSessionStoreReportsNoRuntimeDeltaSource(t *testing.T) {
	store := NewDataPlaneSessionStore(&sessionStoreTestDP{})
	if got := store.SessionDeltas(); got != nil {
		t.Fatalf("SessionDeltas() = %T, want nil for generic dataplane store", got)
	}
}

func TestDeleteWithCompanionsV6RemovesReverse(t *testing.T) {
	forward := SessionKeyV6{Protocol: 17, SrcPort: 1234, DstPort: 53}
	forward.SrcIP[15] = 1
	forward.DstIP[15] = 2
	reverse := SessionKeyV6{Protocol: 17, SrcPort: 53, DstPort: 1234}
	reverse.SrcIP[15] = 2
	reverse.DstIP[15] = 1
	natIP := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	dp := &sessionStoreTestDP{
		v6: map[SessionKeyV6]SessionValueV6{
			forward: {
				ReverseKey: reverse,
				Flags:      SessFlagSNAT,
				NATSrcIP:   natIP,
				NATSrcPort: 53000,
			},
			reverse: {IsReverse: 1},
		},
	}
	store := NewDataPlaneSessionStore(dp)

	if err := store.DeleteWithCompanionsV6(forward, DeleteReasonClusterStale, false); err != nil {
		t.Fatalf("DeleteWithCompanionsV6: %v", err)
	}
	if _, ok := dp.v6[forward]; ok {
		t.Fatal("forward session still present")
	}
	if _, ok := dp.v6[reverse]; ok {
		t.Fatal("reverse session still present")
	}
}

type repairOutcomeSessionStoreDP11360 struct {
	*sessionStoreTestDP
	err error
}

func (d *repairOutcomeSessionStoreDP11360) SetClusterSyncedSessionV4(SessionKey, SessionValue) error {
	return d.err
}

func (d *repairOutcomeSessionStoreDP11360) SetClusterSyncedSessionV6(SessionKeyV6, SessionValueV6) error {
	return d.err
}

func legacyRepairResponseError11360(t *testing.T) error {
	t.Helper()
	data, err := os.ReadFile("userspace/testdata/synced_import_wire.json")
	if err != nil {
		t.Fatalf("read shared synced-import wire fixture: %v", err)
	}
	var rows []struct {
		Variant string `json:"variant"`
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatalf("decode shared synced-import wire fixture: %v", err)
	}
	for _, row := range rows {
		if row.Variant == "AppliedRepairPending" {
			if row.OK || row.Error == "" {
				t.Fatalf("pending repair fixture is not a non-success response: %+v", row)
			}
			return errors.New(row.Error)
		}
	}
	t.Fatal("pending repair fixture is missing")
	return nil
}

func TestPutClusterSyncedV4PreservesRowOnWorkerRepairOutcome11360(t *testing.T) {
	key := SessionKey{
		Protocol: 6,
		SrcIP:    [4]byte{10, 0, 0, 1},
		DstIP:    [4]byte{10, 0, 0, 2},
		SrcPort:  1234,
		DstPort:  80,
	}
	previous := SessionValue{
		State:       SessStateEstablished,
		IngressZone: 1,
		EgressZone:  2,
	}
	for _, sentinel := range []error{
		ErrSyncedImportRepairPending,
		ErrSyncedImportRepairOverflow,
		legacyRepairResponseError11360(t),
	} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			base := &sessionStoreTestDP{v4: map[SessionKey]SessionValue{key: previous}}
			dp := &repairOutcomeSessionStoreDP11360{sessionStoreTestDP: base, err: sentinel}
			err := NewDataPlaneSessionStore(dp).PutClusterSyncedV4(key, SessionValue{
				State:       SessStateEstablished,
				IngressZone: 9,
				EgressZone:  10,
			})
			if !errors.Is(err, sentinel) {
				t.Fatalf("PutClusterSyncedV4 error = %v, want %v", err, sentinel)
			}
			got, getErr := base.GetSessionV4(key)
			if getErr != nil {
				t.Fatalf("GetSessionV4 after repair outcome: %v", getErr)
			}
			if got.State != previous.State ||
				got.IngressZone != previous.IngressZone ||
				got.EgressZone != previous.EgressZone {
				t.Fatalf("pre-existing BPF mirror changed on non-success outcome: got %+v, want %+v",
					got, previous)
			}
		})
	}
}

func TestPutClusterSyncedV6PreservesRowOnWorkerRepairOutcome11360(t *testing.T) {
	key := SessionKeyV6{Protocol: 6, SrcPort: 1234, DstPort: 80}
	key.SrcIP[15] = 1
	key.DstIP[15] = 2
	previous := SessionValueV6{
		State:       SessStateEstablished,
		IngressZone: 1,
		EgressZone:  2,
	}
	for _, sentinel := range []error{
		ErrSyncedImportRepairPending,
		ErrSyncedImportRepairOverflow,
		legacyRepairResponseError11360(t),
	} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			base := &sessionStoreTestDP{v6: map[SessionKeyV6]SessionValueV6{key: previous}}
			dp := &repairOutcomeSessionStoreDP11360{sessionStoreTestDP: base, err: sentinel}
			err := NewDataPlaneSessionStore(dp).PutClusterSyncedV6(key, SessionValueV6{
				State:       SessStateEstablished,
				IngressZone: 9,
				EgressZone:  10,
			})
			if !errors.Is(err, sentinel) {
				t.Fatalf("PutClusterSyncedV6 error = %v, want %v", err, sentinel)
			}
			got, getErr := base.GetSessionV6(key)
			if getErr != nil {
				t.Fatalf("GetSessionV6 after repair outcome: %v", getErr)
			}
			if got.State != previous.State ||
				got.IngressZone != previous.IngressZone ||
				got.EgressZone != previous.EgressZone {
				t.Fatalf("pre-existing BPF mirror changed on non-success outcome: got %+v, want %+v",
					got, previous)
			}
		})
	}
}
