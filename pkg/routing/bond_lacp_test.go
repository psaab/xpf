package routing

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

func TestBondApply8023adLACPParameters_20932(t *testing.T) {
	ops := newFakeBondLinkOps()
	ops.links["ge-0-0-1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 20}}
	ops.links["ge-0-0-2"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-2", Index: 21}}

	// Non-userspace (eBPF) + lacp active uses kernel 802.3ad.
	cfg := &config.Config{
		System: config.SystemConfig{DataplaneType: "ebpf"},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ae0": {
					Name: "ae0",
					MTU:  9000,
					AggregatedEtherOpts: &config.AggregatedEtherOptions{
						LACPActive:         true,
						LACPPeriodic:       "slow",
						LACPSystemPriority: 4096,
						MinimumLinks:       2,
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"},
				"ge-0/0/2": {Name: "ge-0/0/2", LAGParent: "ae0"},
			},
		},
	}

	aeIfaces := AEBondConfigsForApply(cfg)
	if len(aeIfaces) != 1 {
		t.Fatalf("AEBondConfigsForApply len = %d, want 1", len(aeIfaces))
	}

	b := &bondManager{ops: ops}
	if err := b.Apply(aeIfaces); err != nil {
		t.Fatalf("Apply ae0: %v", err)
	}

	bond, ok := ops.links["ae0"].(*netlink.Bond)
	if !ok {
		t.Fatalf("ae0 link = %T, want *netlink.Bond", ops.links["ae0"])
	}
	if bond.Mode != netlink.BOND_MODE_802_3AD {
		t.Fatalf("ae0 mode = %v, want 802.3ad", bond.Mode)
	}
	if bond.LacpRate != netlink.BOND_LACP_RATE_SLOW {
		t.Fatalf("ae0 LacpRate = %v, want slow", bond.LacpRate)
	}
	if bond.XmitHashPolicy != netlink.BOND_XMIT_HASH_POLICY_LAYER3_4 {
		t.Fatalf("ae0 XmitHashPolicy = %v, want layer3+4", bond.XmitHashPolicy)
	}
	if bond.MinLinks != 2 {
		t.Fatalf("ae0 MinLinks = %d, want 2", bond.MinLinks)
	}
	if bond.AdActorSysPrio != 4096 {
		t.Fatalf("ae0 AdActorSysPrio = %d, want 4096", bond.AdActorSysPrio)
	}
	if bond.Miimon != defaultBondMiimonMS || bond.ArpInterval != -1 {
		t.Fatalf("ae0 miimon/arp = %d/%d, want %d/-1", bond.Miimon, bond.ArpInterval, defaultBondMiimonMS)
	}

	// Changing periodic slow -> fast must recreate with new LACP rate.
	cfg.Interfaces.Interfaces["ae0"].AggregatedEtherOpts.LACPPeriodic = "fast"
	if err := b.Apply(AEBondConfigsForApply(cfg)); err != nil {
		t.Fatalf("Apply fast update: %v", err)
	}
	bond2, ok := ops.links["ae0"].(*netlink.Bond)
	if !ok || bond2.LacpRate != netlink.BOND_LACP_RATE_FAST {
		t.Fatalf("ae0 updated LacpRate = %v, want fast", bond2.LacpRate)
	}

	// Under userspace-dp (default or explicit), kernel mode MUST be balance-xor
	// (no split-brain kernel LACPDU TX) with layer3+4 hash & min-links.
	cfg.System.DataplaneType = "userspace"
	if err := b.Apply(AEBondConfigsForApply(cfg)); err != nil {
		t.Fatalf("Apply userspace-dp balance-xor: %v", err)
	}
	bond3, ok := ops.links["ae0"].(*netlink.Bond)
	if !ok || bond3.Mode != netlink.BOND_MODE_BALANCE_XOR {
		t.Fatalf("userspace-dp ae0 mode = %v, want balance-xor", bond3.Mode)
	}
	if bond3.XmitHashPolicy != netlink.BOND_XMIT_HASH_POLICY_LAYER3_4 || bond3.MinLinks != 2 {
		t.Fatalf("userspace-dp ae0 hash/minLinks = %v/%d, want layer3+4/2", bond3.XmitHashPolicy, bond3.MinLinks)
	}

	// Disable on ae0 must keep bond admin-down instead of calling LinkSetUp.
	upBefore := len(ops.setUpCalls)
	downBefore := len(ops.setDownCalls)
	cfg.Interfaces.Interfaces["ae0"].Disable = true
	if err := b.Apply(AEBondConfigsForApply(cfg)); err != nil {
		t.Fatalf("Apply disabled ae0: %v", err)
	}
	if len(ops.setUpCalls) != upBefore {
		t.Fatalf("disabled ae0 triggered unexpected LinkSetUp (%d -> %d)", upBefore, len(ops.setUpCalls))
	}
	if len(ops.setDownCalls) != downBefore+1 || ops.setDownCalls[len(ops.setDownCalls)-1] != "ae0" {
		t.Fatalf("disabled ae0 did not call LinkSetDown: setDownCalls=%v", ops.setDownCalls)
	}
}

type aeModifyLinkOps struct {
	*fakeBondLinkOps
	modified []*netlink.Bond
}

func (m *aeModifyLinkOps) LinkModify(l netlink.Link) error {
	if b, ok := l.(*netlink.Bond); ok {
		cp := *b
		m.modified = append(m.modified, &cp)
		if cur, exists := m.links[b.Attrs().Name].(*netlink.Bond); exists {
			if b.XmitHashPolicy != -1 {
				cur.XmitHashPolicy = b.XmitHashPolicy
			}
			if b.MinLinks >= 0 {
				cur.MinLinks = b.MinLinks
			}
			if b.LacpRate != -1 {
				cur.LacpRate = b.LacpRate
			}
			if b.AdActorSysPrio >= 0 {
				cur.AdActorSysPrio = b.AdActorSysPrio
			}
		}
	}
	return nil
}

func TestBondReconcileAEAttrsOnAdoptAndKeep_20932(t *testing.T) {
	base := newFakeBondLinkOps()
	ops := &aeModifyLinkOps{fakeBondLinkOps: base}
	// Pre-existing adopted 802.3ad kernel bond with drifted rate/prio/minlinks/hash.
	pre := netlink.NewLinkBond(netlink.LinkAttrs{Name: "ae0", Index: 40})
	pre.Mode = netlink.BOND_MODE_802_3AD
	pre.Miimon = defaultBondMiimonMS
	pre.LacpRate = netlink.BOND_LACP_RATE_SLOW
	pre.XmitHashPolicy = netlink.BOND_XMIT_HASH_POLICY_LAYER2
	pre.MinLinks = 1
	pre.AdActorSysPrio = 65535
	ops.links["ae0"] = pre
	ops.links["ge-0-0-1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 41, MasterIndex: 40}}

	cfg := &config.Config{
		System: config.SystemConfig{DataplaneType: "ebpf"},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ae0": {
					Name: "ae0",
					AggregatedEtherOpts: &config.AggregatedEtherOptions{
						LACPActive:         true,
						LACPPeriodic:       "fast",
						LACPSystemPriority: 4096,
						MinimumLinks:       2,
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"},
			},
		},
	}

	b := &bondManager{ops: ops}
	if err := b.Apply(AEBondConfigsForApply(cfg)); err != nil {
		t.Fatalf("Apply adopt drifted ae0: %v", err)
	}
	if len(ops.modified) != 1 {
		t.Fatalf("expected 1 LinkModify on adopt, got %d", len(ops.modified))
	}
	cur := ops.links["ae0"].(*netlink.Bond)
	if cur.LacpRate != netlink.BOND_LACP_RATE_FAST || cur.AdActorSysPrio != 4096 || cur.MinLinks != 2 || cur.XmitHashPolicy != netlink.BOND_XMIT_HASH_POLICY_LAYER3_4 {
		t.Fatalf("adopted ae0 attrs not converged: %+v", cur)
	}
	// Second Apply (KEEP) with already-converged attrs must issue ZERO LinkModify calls.
	if err := b.Apply(AEBondConfigsForApply(cfg)); err != nil {
		t.Fatalf("Apply keep converged ae0: %v", err)
	}
	if len(ops.modified) != 1 {
		t.Fatalf("expected 0 extra LinkModify on converged KEEP, got %d total", len(ops.modified))
	}
	// External drift on KEEP path must be re-converged.
	cur.MinLinks = 1
	if err := b.Apply(AEBondConfigsForApply(cfg)); err != nil {
		t.Fatalf("Apply keep drifted ae0: %v", err)
	}
	if len(ops.modified) != 2 || cur.MinLinks != 2 {
		t.Fatalf("KEEP path did not re-converge drifted MinLinks: modified=%d minLinks=%d", len(ops.modified), cur.MinLinks)
	}
}

func TestBondApplyClusterSingleMemberAE_20932(t *testing.T) {
	ops := newFakeBondLinkOps()
	ops.links["ge-0-0-1"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Index: 30}}

	b := &bondManager{ops: ops, cluster: true, clusterNode: 0}
	ae := &config.InterfaceConfig{
		Name:                "ae0",
		BondMode:            "balance-xor",
		FabricMembers:       []string{"ge-0/0/1"},
		AggregatedEtherOpts: &config.AggregatedEtherOptions{LACPActive: true},
	}
	if err := b.Apply([]*config.InterfaceConfig{ae}); err != nil {
		t.Fatalf("cluster single-member ae Apply: %v", err)
	}
	if bond, ok := ops.links["ae0"].(*netlink.Bond); !ok || bond.Mode != netlink.BOND_MODE_BALANCE_XOR {
		t.Fatalf("expected single-member ae0 balance-xor bond on local cluster node, got %T", ops.links["ae0"])
	}
}
