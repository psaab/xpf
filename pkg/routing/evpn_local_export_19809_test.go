package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type fakeEVPNLocalMACSource19809 struct {
	mu        sync.Mutex
	rows      []EVPNLocalMAC
	truncated bool
	err       error
	calls     int
}

func (f *fakeEVPNLocalMACSource19809) ExportLocalBridgeMACs(
	_ context.Context,
	_ string,
	_ uint32,
) ([]EVPNLocalMAC, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, false, f.err
	}
	cp := append([]EVPNLocalMAC(nil), f.rows...)
	return cp, f.truncated, nil
}

func (f *fakeEVPNLocalMACSource19809) setRows(rows []EVPNLocalMAC, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append([]EVPNLocalMAC(nil), rows...)
	f.err = err
}

type fakeEVPNLocalFDBBackend19809 struct {
	mu           sync.Mutex
	targets      map[uint32]EVPNLocalFDBTarget
	fdb          map[int]map[[6]byte]EVPNLocalFDBEntry
	programCalls int
	withdrawCall int
	listCalls    int
	resolveCalls int
}

func newFakeEVPNLocalFDBBackend19809(targets map[uint32]EVPNLocalFDBTarget) *fakeEVPNLocalFDBBackend19809 {
	b := &fakeEVPNLocalFDBBackend19809{
		targets: make(map[uint32]EVPNLocalFDBTarget, len(targets)),
		fdb:     make(map[int]map[[6]byte]EVPNLocalFDBEntry),
	}
	for k, v := range targets {
		b.targets[k] = v
		b.fdb[v.LocalIfindex] = make(map[[6]byte]EVPNLocalFDBEntry)
	}
	return b
}

func (b *fakeEVPNLocalFDBBackend19809) ResolveTargets(
	_ context.Context,
	domains []EVPNLocalExportDomain,
) (map[uint32]EVPNLocalFDBTarget, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.resolveCalls++
	out := make(map[uint32]EVPNLocalFDBTarget)
	for _, d := range domains {
		if t, ok := b.targets[d.VNI]; ok {
			out[d.VNI] = t
		}
	}
	return out, nil
}

func (b *fakeEVPNLocalFDBBackend19809) ListBridgeFDB(_ context.Context) ([]EVPNLocalFDBEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.listCalls++
	var out []EVPNLocalFDBEntry
	for _, perLink := range b.fdb {
		for _, row := range perLink {
			out = append(out, row)
		}
	}
	return out, nil
}

func (b *fakeEVPNLocalFDBBackend19809) ProgramLocalMAC(_ context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.programCalls++
	if b.fdb[target.LocalIfindex] == nil {
		b.fdb[target.LocalIfindex] = make(map[[6]byte]EVPNLocalFDBEntry)
	}
	b.fdb[target.LocalIfindex][mac] = EVPNLocalFDBEntry{
		LinkIndex: target.LocalIfindex,
		MAC:       mac,
		Flags:     0, // kernel dumps without NTF_SELF for bridge-side entries
		State:     unix.NUD_NOARP,
	}
	return nil
}

func (b *fakeEVPNLocalFDBBackend19809) WithdrawLocalMAC(_ context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.withdrawCall++
	if perLink := b.fdb[target.LocalIfindex]; perLink != nil {
		delete(perLink, mac)
	}
	return nil
}

func (b *fakeEVPNLocalFDBBackend19809) macsOnLink(ifindex int) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for mac, row := range b.fdb[ifindex] {
		if IsExportedLocalFDBEntry(row.Flags, row.State, len(row.MAC)) {
			out = append(out, formatMAC19809(mac))
		}
	}
	slices.Sort(out)
	return out
}

func testEVPNExportConfig19809(vni uint32, underlayRG int) *config.Config {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"lo0": {
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.255.0.1/32"}},
					},
				},
			},
		},
		Protocols: config.ProtocolsConfig{
			EVPN: &config.EVPNConfig{Encapsulation: "vxlan", ExtendedVNIAll: true},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd100",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:           vni,
					SourceAddress: "10.255.0.1",
				},
			},
		},
	}
	if underlayRG > 0 {
		cfg.Interfaces.Interfaces["reth0"] = &config.InterfaceConfig{
			RedundancyGroup: underlayRG,
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"10.255.0.1/32"}},
			},
		}
		cfg.BridgeDomains[0].VXLAN.SourceInterface = "reth0.0"
	}
	return cfg
}

func TestEVPNLocalMACExportAndRetirement19809(t *testing.T) {
	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0"},
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:02", Interface: "ge-0/0/1.0"},
			// Multicast MAC must be ignored.
			{BridgeDomain: "bd100", VNI: 10100, MAC: "01:00:5e:00:00:01", Interface: "ge-0/0/1.0"},
		},
	}
	backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
		10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100"},
	})
	// Pre-populate a kernel PERMANENT entry on bdl10100 (port's own MAC); must NEVER be swept!
	permMAC := [6]byte{0x02, 0xff, 0xff, 0x00, 0x00, 0x01}
	backend.fdb[102][permMAC] = EVPNLocalFDBEntry{
		LinkIndex: 102,
		MAC:       permMAC,
		Flags:     0,
		State:     unix.NUD_PERMANENT,
	}

	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, nil, nil)
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(testEVPNExportConfig19809(10100, 0))
	exp.mu.Unlock()

	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("initial ExportOnce: %v", err)
	}
	want := []string{"02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:02"}
	if got := backend.macsOnLink(102); !slices.Equal(got, want) {
		t.Fatalf("exported MACs = %v, want %v", got, want)
	}
	if _, ok := backend.fdb[102][permMAC]; !ok {
		t.Fatalf("permanent kernel bridge entry was erroneously deleted")
	}

	// Idempotent repeat pass must perform zero new Program/Withdraw calls.
	progBefore, withBefore := backend.programCalls, backend.withdrawCall
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("repeat ExportOnce: %v", err)
	}
	if backend.programCalls != progBefore || backend.withdrawCall != withBefore {
		t.Fatalf("idempotent pass mutated FDB: prog %d->%d withdraw %d->%d",
			progBefore, backend.programCalls, withBefore, backend.withdrawCall)
	}

	// Simulate MAC 02 aging out / moving to remote VTEP while 03 is learned locally.
	src.setRows([]EVPNLocalMAC{
		{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0"},
		{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:03", Interface: "ge-0/0/2.0"},
	}, nil)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("move/age ExportOnce: %v", err)
	}
	wantAfter := []string{"02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:03"}
	if got := backend.macsOnLink(102); !slices.Equal(got, wantAfter) {
		t.Fatalf("after age/move MACs = %v, want %v", got, wantAfter)
	}

	// Stop retires all remaining exported MACs cleanly while preserving permanent kernel entry.
	exp.Stop()
	if got := backend.macsOnLink(102); len(got) != 0 {
		t.Fatalf("expected all exported MACs retired on Stop, got %v", got)
	}
	if _, ok := backend.fdb[102][permMAC]; !ok {
		t.Fatalf("permanent kernel bridge entry was erroneously deleted on Stop")
	}
}

func TestEVPNLocalMACLoopPrevention19809(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 0)

	// Fake EVPNFDBProvider that returns:
	// - our own locally learned MAC reflected back via a remote VTEP (must be blocked!),
	// - a genuine remote MAC behind a remote VTEP (must be imported!),
	// - a self-VTEP entry (already blocked by localAddrs/localVTEP).
	remoteVTEP := netip.MustParseAddr("10.255.0.2")
	reflectedVTEP := netip.MustParseAddr("10.255.0.9")
	localVTEP := netip.MustParseAddr("10.255.0.1")

	prov := &fakeEVPNProvider19576{
		entries: []EVPNFDBEntry{
			{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: reflectedVTEP, Bestpath: true},
			{VNI: 10100, MAC: "02:aa:bb:cc:dd:01", RemoteVTEP: localVTEP, Bestpath: true},
			{VNI: 10100, MAC: "02:bb:cc:dd:ee:02", RemoteVTEP: remoteVTEP, Bestpath: true},
		},
	}

	var latest []EVPNDomainState
	mirror := NewEVPNFDBMirror(prov, time.Hour, func(states []EVPNDomainState) error {
		latest = states
		return nil
	})
	mirror.mu.Lock()
	mirror.desired, mirror.localAddrs, _ = extractDesiredEVPNDomains19576(cfg)
	mirror.mu.Unlock()

	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0"},
		},
	}
	backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
		10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100"},
	})
	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, nil, mirror.SetExportedLocalMACs)
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// Step 1: Export local MAC -> feeds loop-prevention set into mirror.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("ExportOnce: %v", err)
	}
	// Step 2: Run mirror SyncOnce -> exported local MAC must NOT be imported, and reflectedVTEP must NOT pollute VTEPs.
	if err := mirror.SyncOnce(context.Background()); err != nil {
		t.Fatalf("mirror SyncOnce: %v", err)
	}
	if len(latest) != 1 {
		t.Fatalf("expected 1 EVPN domain state, got %+v", latest)
	}
	if len(latest[0].RemoteMACs) != 1 || latest[0].RemoteMACs[0].MAC != "02:bb:cc:dd:ee:02" {
		t.Fatalf("loop-prevention failed: RemoteMACs = %+v, want only 02:bb:cc:dd:ee:02", latest[0].RemoteMACs)
	}
	if !slices.Equal(latest[0].LearnedRemoteVTEPs, []string{"10.255.0.2"}) {
		t.Fatalf("reflected Type-2 for exported local MAC polluted LearnedRemoteVTEPs: %v", latest[0].LearnedRemoteVTEPs)
	}

	// Step 3: Station 02:aa:bb:cc:dd:01 moves off local port -> retires from exporter -> mirror may now import it as remote!
	src.setRows(nil, nil)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("retire ExportOnce: %v", err)
	}
	if err := mirror.SyncOnce(context.Background()); err != nil {
		t.Fatalf("post-move mirror SyncOnce: %v", err)
	}
	if len(latest[0].RemoteMACs) != 2 {
		t.Fatalf("expected moved station to become importable after local retirement, got %+v", latest[0].RemoteMACs)
	}
}

func TestEVPNLocalMACExportHAStandbyGatingAndDemotion19809(t *testing.T) {
	cfg := testEVPNExportConfig19809(10100, 1)
	var rg1Active atomic.Bool
	var rg2Active atomic.Bool
	// Start in standby (both RG1 and RG2 inactive).
	rg1Active.Store(false)
	rg2Active.Store(false)

	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:00:00:00:01", RedundancyGroup: 1},
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:00:00:00:02", RedundancyGroup: 2},
		},
	}
	backend := newFakeEVPNLocalFDBBackend19809(map[uint32]EVPNLocalFDBTarget{
		10100: {VNI: 10100, BridgeDomain: "bd100", BridgeIfindex: 100, VxlanIfindex: 101, LocalIfindex: 102, LocalPortName: "bdl10100"},
	})
	var notified atomic.Int32
	exp := NewEVPNLocalMACExporter(src, backend, time.Hour, func(rg int) bool {
		switch rg {
		case 1:
			return rg1Active.Load()
		case 2:
			return rg2Active.Load()
		default:
			return rg1Active.Load()
		}
	}, func(_ map[uint32]map[string]bool) {
		notified.Add(1)
	})
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// 1. Standby node MUST NOT poll dataplane or mutate kernel FDB.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("standby ExportOnce: %v", err)
	}
	if backend.programCalls != 0 || backend.withdrawCall != 0 || backend.resolveCalls != 0 || backend.listCalls != 0 {
		t.Fatalf("standby node touched kernel FDB: prog=%d withdraw=%d resolve=%d list=%d",
			backend.programCalls, backend.withdrawCall, backend.resolveCalls, backend.listCalls)
	}
	if src.calls != 0 {
		t.Fatalf("standby node polled dataplane source (%d calls)", src.calls)
	}

	// 2. Promote RG1 only: MAC on RG1 exports, MAC on standby RG2 stays suppressed.
	rg1Active.Store(true)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("rg1-active ExportOnce: %v", err)
	}
	if got := backend.macsOnLink(102); !slices.Equal(got, []string{"02:aa:00:00:00:01"}) {
		t.Fatalf("expected only RG1 MAC exported, got %v", got)
	}

	// 3. Promote RG2 as well: both MACs export.
	rg2Active.Store(true)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("rg1+rg2-active ExportOnce: %v", err)
	}
	if got := backend.macsOnLink(102); !slices.Equal(got, []string{"02:aa:00:00:00:01", "02:aa:00:00:00:02"}) {
		t.Fatalf("expected both RG1 & RG2 MACs exported, got %v", got)
	}

	// 4. Demote RG1 (domain underlay RG) while simulating helper IPC error:
	// MUST STILL retire previously exported MACs cleanly!
	rg1Active.Store(false)
	rg2Active.Store(false)
	src.setRows(nil, errors.New("helper restarting"))
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("demotion ExportOnce: %v", err)
	}
	if got := backend.macsOnLink(102); len(got) != 0 {
		t.Fatalf("demotion did not retire exported MACs: %v", got)
	}
	if snap := exp.ExportedSnapshot(); len(snap) != 0 {
		t.Fatalf("ExportedSnapshot non-empty after demotion: %v", snap)
	}

	// 5. Subsequent standby pass performs zero further kernel mutations.
	progAfter, withAfter := backend.programCalls, backend.withdrawCall
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("post-demotion standby ExportOnce: %v", err)
	}
	if backend.programCalls != progAfter || backend.withdrawCall != withAfter {
		t.Fatalf("post-demotion standby pass mutated kernel FDB: prog %d->%d withdraw %d->%d",
			progAfter, backend.programCalls, withAfter, backend.withdrawCall)
	}
}

const netnsChild19809 = "XPF_19809_NETNS_CHILD"

// TestEVPNLocalMACExportNetnsBidirectional19809 exercises the real Linux kernel
// bridge + VXLAN + dummy local-port netlink path inside an isolated network
// namespace: local MAC export, loop-prevention against NetlinkEVPNFDBProvider,
// remote Type-2 import on the VXLAN port, and clean retirement on aging/Stop.
func TestEVPNLocalMACExportNetnsBidirectional19809(t *testing.T) {
	if os.Getenv(netnsChild19809) == "1" {
		evpnLocalExportNetnsChild19809(t)
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		testguard.NetnsUnavailable(t, "unshare not available")
	}
	cmd := testguard.ReexecCommand(t, "unshare", append(testguard.UnshareFlags("-rn"), os.Args[0],
		"-test.run", "^TestEVPNLocalMACExportNetnsBidirectional19809$", "-test.count=1", "-test.v")...)
	cmd.Env = append(os.Environ(), netnsChild19809+"=1")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "NETNS-CHILD-STARTED-19809") {
		if os.Getenv("XPF_REQUIRE_NETNS") == "" {
			testguard.NetnsUnavailable(t, "netns unavailable (%v): %s", err, out)
		}
		t.Fatalf("netns child never started (%v): %s", err, out)
	}
	if err != nil || !strings.Contains(string(out), "NETNS-CHILD-PASSED-19809") {
		t.Fatalf("real-kernel EVPN bidirectional netns cell failed (%v):\n%s", err, out)
	}
}

func evpnLocalExportNetnsChild19809(t *testing.T) {
	t.Log("NETNS-CHILD-STARTED-19809")

	// Build a Linux EVPN twin: br10100 + vx10100 (VNI 10100) + bdl10100 (dummy local port).
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br10100"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatalf("add bridge br10100: %v", err)
	}
	brLink, err := netlink.LinkByName("br10100")
	if err != nil {
		t.Fatalf("lookup br10100: %v", err)
	}

	vx := &netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: "vx10100"},
		VxlanId:   10100,
		SrcAddr:   net.ParseIP("10.255.0.1"),
		Port:      4789,
		Learning:  false,
	}
	if err := netlink.LinkAdd(vx); err != nil {
		t.Fatalf("add vxlan vx10100: %v", err)
	}
	vxLink, err := netlink.LinkByName("vx10100")
	if err != nil {
		t.Fatalf("lookup vx10100: %v", err)
	}

	loc := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "bdl10100"}}
	if err := netlink.LinkAdd(loc); err != nil {
		t.Fatalf("add dummy bdl10100: %v", err)
	}
	locLink, err := netlink.LinkByName("bdl10100")
	if err != nil {
		t.Fatalf("lookup bdl10100: %v", err)
	}

	for _, l := range []netlink.Link{vxLink, locLink} {
		if err := netlink.LinkSetMaster(l, brLink); err != nil {
			t.Fatalf("enslave %s: %v", l.Attrs().Name, err)
		}
	}
	for _, l := range []netlink.Link{vxLink, locLink, brLink} {
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatalf("set %s up: %v", l.Attrs().Name, err)
		}
	}

	// Program one remote EVPN Type-2 MAC on vx10100 (as FRR zebra does: self permanent dst <vtep>).
	remoteMAC, _ := net.ParseMAC("02:bb:cc:dd:ee:02")
	if err := netlink.NeighAppend(&netlink.Neigh{
		LinkIndex:    vxLink.Attrs().Index,
		Family:       unix.AF_BRIDGE,
		State:        unix.NUD_PERMANENT,
		Flags:        unix.NTF_SELF,
		HardwareAddr: remoteMAC,
		IP:           net.ParseIP("10.255.0.2"),
	}); err != nil {
		t.Fatalf("install remote VXLAN FDB row: %v", err)
	}

	cfg := testEVPNExportConfig19809(10100, 0)
	var mirrorStates []EVPNDomainState
	mirror := NewEVPNFDBMirror(NetlinkEVPNFDBProvider{}, time.Hour, func(states []EVPNDomainState) error {
		mirrorStates = states
		return nil
	})
	mirror.mu.Lock()
	mirror.desired, mirror.localAddrs, _ = extractDesiredEVPNDomains19576(cfg)
	mirror.mu.Unlock()

	src := &fakeEVPNLocalMACSource19809{
		rows: []EVPNLocalMAC{
			{BridgeDomain: "bd100", VNI: 10100, MAC: "02:aa:bb:cc:dd:01", Interface: "ge-0/0/1.0"},
		},
	}
	exp := NewEVPNLocalMACExporter(src, NetlinkEVPNLocalFDBBackend{}, time.Hour, nil, mirror.SetExportedLocalMACs)
	exp.mu.Lock()
	exp.desired = extractEVPNLocalExportDomains19809(cfg)
	exp.mu.Unlock()

	// Export local AF_XDP MAC onto real Linux bdl10100.
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("real-netns ExportOnce: %v", err)
	}

	// Verify kernel FDB on bdl10100 carries 02:aa:bb:cc:dd:01 as master static (NUD_NOARP, !NUD_PERMANENT, !NTF_SELF).
	fdbRows, err := NetlinkEVPNLocalFDBBackend{}.ListBridgeFDB(context.Background())
	if err != nil {
		t.Fatalf("ListBridgeFDB: %v", err)
	}
	foundLocal := false
	for _, r := range fdbRows {
		if r.LinkIndex == locLink.Attrs().Index &&
			IsExportedLocalFDBEntry(r.Flags, r.State, len(r.MAC)) &&
			formatMAC19809(r.MAC) == "02:aa:bb:cc:dd:01" {
			foundLocal = true
			break
		}
	}
	if !foundLocal {
		t.Fatalf("exported local MAC 02:aa:bb:cc:dd:01 not found on kernel bdl10100 FDB: %+v", fdbRows)
	}

	// Verify NetlinkEVPNFDBProvider + EVPNFDBMirror imports remote 02:bb:cc:dd:ee:02
	// and NEVER re-imports our exported local 02:aa:bb:cc:dd:01.
	if err := mirror.SyncOnce(context.Background()); err != nil {
		t.Fatalf("real-netns mirror SyncOnce: %v", err)
	}
	if len(mirrorStates) != 1 || len(mirrorStates[0].RemoteMACs) != 1 ||
		mirrorStates[0].RemoteMACs[0].MAC != "02:bb:cc:dd:ee:02" ||
		mirrorStates[0].RemoteMACs[0].RemoteVTEP != "10.255.0.2" {
		t.Fatalf("unexpected mirror state in real netns: %+v", mirrorStates)
	}

	// Retire local MAC and verify kernel bdl10100 FDB no longer carries it.
	src.setRows(nil, nil)
	if err := exp.ExportOnce(context.Background()); err != nil {
		t.Fatalf("real-netns retire ExportOnce: %v", err)
	}
	fdbAfter, err := NetlinkEVPNLocalFDBBackend{}.ListBridgeFDB(context.Background())
	if err != nil {
		t.Fatalf("ListBridgeFDB after retire: %v", err)
	}
	for _, r := range fdbAfter {
		if r.LinkIndex == locLink.Attrs().Index &&
			IsExportedLocalFDBEntry(r.Flags, r.State, len(r.MAC)) &&
			formatMAC19809(r.MAC) == "02:aa:bb:cc:dd:01" {
			t.Fatalf("exported local MAC remained on kernel bdl10100 after retirement")
		}
	}

	t.Log("NETNS-CHILD-PASSED-19809")
}
