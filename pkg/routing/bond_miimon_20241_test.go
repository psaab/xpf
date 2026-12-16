package routing

import (
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

type modifiableBondLinkOps20241 struct {
	*fakeBondLinkOps
	modifyCalls      int
	lastPatchArpIntv int
}

func (f *modifiableBondLinkOps20241) LinkModify(l netlink.Link) error {
	f.modifyCalls++
	if patch, ok := l.(*netlink.Bond); ok {
		f.lastPatchArpIntv = patch.ArpInterval
		if cur, ok := f.links[l.Attrs().Name].(*netlink.Bond); ok {
			if patch.Miimon >= 0 {
				cur.Miimon = patch.Miimon
			}
			if patch.ArpInterval >= 0 {
				cur.ArpInterval = patch.ArpInterval
			}
		}
	}
	return nil
}

// TestBondApplySetsAndReconcilesMiimon20241 verifies that bondManager.Apply
// sets Miimon=100ms while omitting IFLA_BOND_ARP_INTERVAL (ArpInterval=-1) on
// creation and LinkModify so 802.3ad bonds are not rejected with -EACCES,
// reconciles monitoring in place when adopting a zero-miimon bond, and does
// not churn already-monitored bonds (#20241).
func TestBondApplySetsAndReconcilesMiimon20241(t *testing.T) {
	ops := &modifiableBondLinkOps20241{fakeBondLinkOps: newFakeBondLinkOps()}
	ops.links["fabm0"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fabm0", Index: 10}}
	ops.links["fabm1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fabm1", Index: 11}}

	cfg := []*config.InterfaceConfig{{
		Name:          "fab0",
		BondMode:      "active-backup",
		FabricMembers: []string{"fabm0", "fabm1"},
	}}
	b := &bondManager{ops: ops}
	if err := b.Apply(cfg); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	created, ok := ops.links["fab0"].(*netlink.Bond)
	if !ok {
		t.Fatalf("fab0 link = %T, want *netlink.Bond", ops.links["fab0"])
	}
	if created.Mode != netlink.BOND_MODE_ACTIVE_BACKUP {
		t.Fatalf("fab0 mode = %v, want active-backup", created.Mode)
	}
	if created.Miimon != defaultBondMiimonMS || created.ArpInterval != -1 {
		t.Fatalf("created fab0 monitor = (miimon=%d, arp_interval=%d), want (%d, -1 [unset])",
			created.Miimon, created.ArpInterval, defaultBondMiimonMS)
	}

	// No-op re-apply on already-monitored bond must not call LinkModify.
	if err := b.Apply(cfg); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if ops.modifyCalls != 0 {
		t.Fatalf("expected 0 LinkModify calls on already-monitored bond, got %d", ops.modifyCalls)
	}

	// Simulate restart adoption of a pre-existing zero-miimon active-backup bond:
	// MUST reconcile miimon in place without LinkDel/LinkAdd and omit ArpInterval.
	created.Miimon = 0
	created.ArpInterval = 0
	b2 := &bondManager{ops: ops}
	if err := b2.Apply(cfg); err != nil {
		t.Fatalf("adopt Apply: %v", err)
	}
	if ops.modifyCalls != 1 {
		t.Fatalf("expected 1 LinkModify call on zero-miimon adopt, got %d", ops.modifyCalls)
	}
	if ops.lastPatchArpIntv != -1 {
		t.Fatalf("LinkModify patch ArpInterval = %d, want -1 (omitted for 802.3ad compatibility)", ops.lastPatchArpIntv)
	}
	if created.Miimon != defaultBondMiimonMS || created.ArpInterval != 0 {
		t.Fatalf("adopted fab0 monitor = (miimon=%d, arp_interval=%d), want (%d, 0)",
			created.Miimon, created.ArpInterval, defaultBondMiimonMS)
	}
}

// TestBondActiveBackupMiimonAndFailoverNetns20241 runs in an isolated kernel
// netns to verify real Linux bonding miimon=100/arp_interval=0 on create,
// adopt, and unchanged recreate, and confirms active-slave failover when the
// active member veth peer goes down (#20241).
func TestBondActiveBackupMiimonAndFailoverNetns20241(t *testing.T) {
	if _, err := testguard.EnterNewNetns(t); err != nil {
		t.Fatalf("create private netns (run under testguard-run.sh or unshare -rn): %v", err)
	}
	bondMiimonNetnsChild20241(t)
}

func bondMiimonNetnsChild20241(t *testing.T) {
	handle, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink.NewHandle: %v", err)
	}
	defer handle.Close()

	// Create two veth pairs so bringing a peer link down drops carrier on the member.
	addVeth := func(name, peer string) (netlink.Link, netlink.Link) {
		v := &netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: name},
			PeerName:  peer,
		}
		if err := handle.LinkAdd(v); err != nil {
			t.Fatalf("add veth %s/%s: %v", name, peer, err)
		}
		l, err := handle.LinkByName(name)
		if err != nil {
			t.Fatalf("lookup %s: %v", name, err)
		}
		p, err := handle.LinkByName(peer)
		if err != nil {
			t.Fatalf("lookup %s: %v", peer, err)
		}
		if err := handle.LinkSetUp(p); err != nil {
			t.Fatalf("set %s up: %v", peer, err)
		}
		return l, p
	}

	m0, p0 := addVeth("fabm0", "fabp0")
	m1, p1 := addVeth("fabm1", "fabp1")

	cfg := []*config.InterfaceConfig{{
		Name:          "fab0",
		BondMode:      "active-backup",
		FabricMembers: []string{"fabm0", "fabm1"},
	}}

	b := &bondManager{ops: handle}
	if err := b.Apply(cfg); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}

	readBond := func() *netlink.Bond {
		l, err := handle.LinkByName("fab0")
		if err != nil {
			t.Fatalf("LinkByName(fab0): %v", err)
		}
		bl, ok := l.(*netlink.Bond)
		if !ok {
			t.Fatalf("fab0 type = %T, want *netlink.Bond", l)
		}
		return bl
	}

	bl := readBond()
	if bl.Miimon != defaultBondMiimonMS || bl.ArpInterval != 0 {
		t.Fatalf("kernel fab0 after create: miimon=%d arp_interval=%d, want (%d, 0)",
			bl.Miimon, bl.ArpInterval, defaultBondMiimonMS)
	}

	// Wait for an active slave to be selected, then drop its peer carrier and
	// verify MII monitoring fails over active_slave to the other member.
	var initialActive int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bl = readBond()
		if bl.ActiveSlave == m0.Attrs().Index || bl.ActiveSlave == m1.Attrs().Index {
			initialActive = bl.ActiveSlave
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if initialActive == 0 {
		t.Fatalf("fab0 never selected an active slave (m0=%d m1=%d active=%d)",
			m0.Attrs().Index, m1.Attrs().Index, bl.ActiveSlave)
	}

	peerToDrop := p0
	wantBackup := m1.Attrs().Index
	if initialActive == m1.Attrs().Index {
		peerToDrop = p1
		wantBackup = m0.Attrs().Index
	}
	if err := handle.LinkSetDown(peerToDrop); err != nil {
		t.Fatalf("drop peer %s: %v", peerToDrop.Attrs().Name, err)
	}

	failedOver := false
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bl = readBond()
		if bl.ActiveSlave == wantBackup {
			failedOver = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !failedOver {
		t.Fatalf("active-backup bond failed to switch active slave from %d to %d after peer down (cur=%d miimon=%d)",
			initialActive, wantBackup, bl.ActiveSlave, bl.Miimon)
	}

	// Unchanged-config recreation after out-of-band LinkDel must also carry miimon=100.
	if err := handle.LinkDel(bl); err != nil {
		t.Fatalf("LinkDel fab0: %v", err)
	}
	if err := b.Apply(cfg); err != nil {
		t.Fatalf("recreate Apply: %v", err)
	}
	bl = readBond()
	if bl.Miimon != defaultBondMiimonMS || bl.ArpInterval != 0 {
		t.Fatalf("kernel fab0 after unchanged recreate: miimon=%d arp_interval=%d, want (%d, 0)",
			bl.Miimon, bl.ArpInterval, defaultBondMiimonMS)
	}
}

// TestBond8023adMiimonCreateAndAdoptNetns20241 verifies in a real Linux kernel
// netns that 802.3ad (LACP) bond creation and zero-miimon adoption via
// LinkModify succeed without -EACCES (omitting IFLA_BOND_ARP_INTERVAL) and
// converge miimon=100ms (#20241).
func TestBond8023adMiimonCreateAndAdoptNetns20241(t *testing.T) {
	if _, err := testguard.EnterNewNetns(t); err != nil {
		t.Fatalf("create private netns (run under testguard-run.sh or unshare -rn): %v", err)
	}
	handle, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink.NewHandle: %v", err)
	}
	defer handle.Close()

	for _, name := range []string{"lacpm0", "lacpm1", "lacpa0"} {
		if err := handle.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatalf("add dummy %s: %v", name, err)
		}
	}

	// 1. Fresh 802.3ad bond creation via bondManager.Apply must succeed with miimon=100.
	cfgCreate := []*config.InterfaceConfig{{
		Name:          "fablacp0",
		BondMode:      "802.3ad",
		FabricMembers: []string{"lacpm0", "lacpm1"},
	}}
	b := &bondManager{ops: handle}
	if err := b.Apply(cfgCreate); err != nil {
		t.Fatalf("802.3ad create Apply failed: %v", err)
	}
	l, err := handle.LinkByName("fablacp0")
	if err != nil {
		t.Fatalf("LinkByName(fablacp0): %v", err)
	}
	bl, ok := l.(*netlink.Bond)
	if !ok {
		t.Fatalf("fablacp0 type = %T, want *netlink.Bond", l)
	}
	if bl.Mode != netlink.BOND_MODE_802_3AD || bl.Miimon != defaultBondMiimonMS || bl.ArpInterval != 0 {
		t.Fatalf("created fablacp0 = (mode=%v miimon=%d arp_interval=%d), want (802.3ad, %d, 0)",
			bl.Mode, bl.Miimon, bl.ArpInterval, defaultBondMiimonMS)
	}

	// 2. Real-kernel LinkModify (reconcileBondMonitor) against the live 802.3ad
	// bond must succeed without -EACCES (omitting IFLA_BOND_ARP_INTERVAL).
	zeroMiimonView := &netlink.Bond{
		LinkAttrs:   bl.LinkAttrs,
		Mode:        bl.Mode,
		Miimon:      0,
		ArpInterval: 0,
	}
	if err := b.reconcileBondMonitor("fablacp0", zeroMiimonView); err != nil {
		t.Fatalf("802.3ad reconcileBondMonitor LinkModify failed: %v", err)
	}

	// 3. Pre-existing zero-miimon active-backup bond adopted by a fresh
	// bondManager must converge miimon=100 in place (same ifindex) via LinkModify.
	pre := netlink.NewLinkBond(netlink.LinkAttrs{Name: "fabab1"})
	pre.Mode = netlink.BOND_MODE_ACTIVE_BACKUP
	if err := handle.LinkAdd(pre); err != nil {
		t.Fatalf("pre-create zero-miimon active-backup bond: %v", err)
	}
	preLink, err := handle.LinkByName("fabab1")
	if err != nil {
		t.Fatalf("LinkByName(fabab1): %v", err)
	}
	preBond, ok := preLink.(*netlink.Bond)
	if !ok || preBond.Miimon != 0 {
		t.Fatalf("precondition failed: fabab1 = %T miimon=%d", preLink, preBond.Miimon)
	}
	preIndex := preBond.Attrs().Index

	bAdopt := &bondManager{ops: handle}
	cfgAdopt := []*config.InterfaceConfig{{
		Name:          "fabab1",
		BondMode:      "active-backup",
		FabricMembers: []string{"lacpa0"},
	}}
	if err := bAdopt.Apply(cfgAdopt); err != nil {
		t.Fatalf("zero-miimon adopt Apply failed: %v", err)
	}
	l2, err := handle.LinkByName("fabab1")
	if err != nil {
		t.Fatalf("LinkByName(fabab1) after adopt: %v", err)
	}
	bl2, ok := l2.(*netlink.Bond)
	if !ok {
		t.Fatalf("fabab1 type = %T, want *netlink.Bond", l2)
	}
	if bl2.Attrs().Index != preIndex {
		t.Fatalf("adopt flapped bond: ifindex %d -> %d, want in-place LinkModify", preIndex, bl2.Attrs().Index)
	}
	if bl2.Mode != netlink.BOND_MODE_ACTIVE_BACKUP || bl2.Miimon != defaultBondMiimonMS || bl2.ArpInterval != 0 {
		t.Fatalf("adopted fabab1 = (mode=%v miimon=%d arp_interval=%d), want (active-backup, %d, 0)",
			bl2.Mode, bl2.Miimon, bl2.ArpInterval, defaultBondMiimonMS)
	}
}
