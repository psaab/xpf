package lldp

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// #20828: an in-place port MAC change at the same interface name and ifindex
// must be detected by HasReplacedSessionInterface and refresh the transmitted
// Ethernet source MAC on re-Apply while preserving the management chassis ID;
// an unchanged port MAC must report false (no churn).
func TestLLDPInPlacePortMACChangeRefreshesSourceMAC_20828(t *testing.T) {
	origLookup := interfaceByNameFn
	origNewSess := newIfSessionFn
	t.Cleanup(func() {
		interfaceByNameFn = origLookup
		newIfSessionFn = origNewSess
	})

	oldPortMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0x00, 0x00, 0x01}
	newPortMAC := net.HardwareAddr{0x02, 0xcc, 0xdd, 0x00, 0x00, 0x02}
	mgmtChassis := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	var mu sync.Mutex
	curIface := &net.Interface{
		Name:         "ge-0-0-1",
		Index:        17,
		HardwareAddr: append(net.HardwareAddr(nil), oldPortMAC...),
	}
	interfaceByNameFn = func(name string) (*net.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		if name != curIface.Name {
			return nil, net.UnknownNetworkError("not found")
		}
		cp := *curIface
		cp.HardwareAddr = append(net.HardwareAddr(nil), curIface.HardwareAddr...)
		return &cp, nil
	}

	frames := make(chan []byte, 8)
	newIfSessionFn = func(iface *net.Interface) (*ifSession, error) {
		stopCh := make(chan struct{})
		return &ifSession{
			iface:        iface,
			kernelName:   iface.Name,
			boundIfIndex: iface.Index,
			boundMAC:     iface.HardwareAddr.String(),
			txFD:         -1,
			stopCh:       stopCh,
			recvFn: func([]byte) (int, int, error) {
				<-stopCh
				return 0, 0, errRecvStopped
			},
			sendFn: func(frame []byte) error {
				cp := append([]byte(nil), frame...)
				select {
				case frames <- cp:
				default:
				}
				return nil
			},
		}, nil
	}

	mgr := New()
	defer mgr.Stop()

	cfg := &LLDPConfig{
		Interval:       60,
		HoldMultiplier: 4,
		SystemName:     "fw-test",
		ChassisMAC:     mgmtChassis,
		Interfaces:     []LLDPInterface{{Name: "ge-0/0/1"}},
	}
	if unresolved := mgr.Apply(context.Background(), cfg); len(unresolved) != 0 {
		t.Fatalf("initial Apply unresolved = %v, want empty", unresolved)
	}

	// Capture initial frame: Ethernet src == oldPortMAC, Chassis ID == mgmtChassis.
	var first []byte
	select {
	case first = <-frames:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial LLDP frame")
	}
	if !bytes.Equal(first[6:12], oldPortMAC) {
		t.Fatalf("initial frame src MAC = %x, want %x", first[6:12], oldPortMAC)
	}
	if !bytes.Contains(first[14:], mgmtChassis) {
		t.Fatalf("initial frame missing management chassis MAC %x", mgmtChassis)
	}

	// Unchanged MAC must NOT signal replacement.
	if mgr.HasReplacedSessionInterface() {
		t.Fatal("HasReplacedSessionInterface() = true for unchanged name/ifindex/MAC, want false")
	}

	// Restore permanent MAC in place: same name, same ifindex (17), new MAC.
	mu.Lock()
	curIface.HardwareAddr = append(net.HardwareAddr(nil), newPortMAC...)
	mu.Unlock()

	if !mgr.HasReplacedSessionInterface() {
		t.Fatal("HasReplacedSessionInterface() = false after in-place MAC change, want true")
	}

	// Re-apply unchanged config (as daemon_apply_tail does when lldpRecoveryDue fires).
	if unresolved := mgr.Apply(context.Background(), cfg); len(unresolved) != 0 {
		t.Fatalf("re-Apply unresolved = %v, want empty", unresolved)
	}
	var next []byte
	select {
	case next = <-frames:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for refreshed LLDP frame")
	}
	if !bytes.Equal(next[6:12], newPortMAC) {
		t.Fatalf("refreshed frame src MAC = %x, want %x", next[6:12], newPortMAC)
	}
	if !bytes.Contains(next[14:], mgmtChassis) {
		t.Fatalf("refreshed frame lost management chassis MAC %x", mgmtChassis)
	}
	if mgr.HasReplacedSessionInterface() {
		t.Fatal("HasReplacedSessionInterface() = true after MAC refresh, want false")
	}
}
