package daemon

import (
	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
)

// staticFRRHAOwnership19109 supplies deterministic uniform ownership answers
// (all-owned or all-demoted) to assembleFRRConfigOwned during graceful HA
// shutdown (#19109, #19122). Pure boolean fields satisfy
// TestFRRRenderOwnershipReadsCensus19050.
type staticFRRHAOwnership19109 struct {
	dataPrimary bool
	rg0Primary  bool
	anyPrimary  bool
}

func (s staticFRRHAOwnership19109) IsLocalPrimary(rgID int) bool {
	if rgID == 0 {
		return s.rg0Primary
	}
	return s.dataPrimary
}

func (s staticFRRHAOwnership19109) LocalGroupPrimary(rgID int) (bool, bool) {
	if rgID == 0 {
		return s.rg0Primary, true
	}
	return s.dataPrimary, true
}

func (s staticFRRHAOwnership19109) IsLocalPrimaryAny() bool {
	return s.anyPrimary
}

// preResignFRROwnership19109 freezes the node's exact pre-resign primary RG
// set before ResignForPlannedShutdown mutates live cluster ownership (#19109,
// #19122). Pure struct-field reads satisfy TestFRRRenderOwnershipReadsCensus19050.
type preResignFRROwnership19109 struct {
	primaryByRG map[int]bool
	rg0Primary  bool
	rg0Known    bool
	anyPrimary  bool
}

func (s preResignFRROwnership19109) IsLocalPrimary(rgID int) bool {
	return s.primaryByRG[rgID]
}

func (s preResignFRROwnership19109) LocalGroupPrimary(rgID int) (bool, bool) {
	if rgID == 0 {
		return s.rg0Primary, s.rg0Known
	}
	p, ok := s.primaryByRG[rgID]
	return p, ok
}

func (s preResignFRROwnership19109) IsLocalPrimaryAny() bool {
	return s.anyPrimary
}

// snapshotPreResignFRROwnership19109 captures the node's exact pre-resign
// primary RG and RG0 ownership via callback-free cluster reads synchronously
// before cluster-resign.
func snapshotPreResignFRROwnership19109(cm *cluster.Manager, cfg *config.Config) preResignFRROwnership19109 {
	snap := preResignFRROwnership19109{
		primaryByRG: make(map[int]bool),
	}
	if cm == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return snap
	}
	snap.anyPrimary = cm.IsLocalPrimaryAny()
	snap.rg0Primary, snap.rg0Known = cm.LocalGroupPrimary(0)
	for _, rgID := range cfg.RethRGOwners() {
		if _, seen := snap.primaryByRG[rgID]; !seen {
			snap.primaryByRG[rgID] = cm.IsLocalPrimary(rgID)
		}
	}
	return snap
}

// buildFRRGracefulShutdownWithdrawInput builds the all-owned, actual
// pre-resign-owned, and all-demoted FRR renders needed by
// frr.Manager.StopWithGracefulWithdraw (#19109, #19122). Every render flows
// through assembleFRRConfigOwned on a minimal Daemon view (no DHCP/netlink
// queries) so the #19050 ownership dependency census and canonical HA
// filtering stay single-sourced.
func (d *Daemon) buildFRRGracefulShutdownWithdrawInput(
	cfg *config.Config,
	preResign preResignFRROwnership19109,
) *frr.GracefulShutdownWithdrawInput {
	if d == nil || cfg == nil || cfg.Chassis.Cluster == nil || d.cluster == nil {
		return nil
	}
	peerCfg, _ := d.peerRAConfig(cfg)
	render := func(o frrHAOwnership) *frr.FullConfig {
		return (&Daemon{cluster: d.cluster}).assembleFRRConfigOwned(cfg, nil, [2][]netlink.Route{}, peerCfg, o)
	}
	return &frr.GracefulShutdownWithdrawInput{
		AllOwned:       render(staticFRRHAOwnership19109{dataPrimary: true, rg0Primary: true, anyPrimary: true}),
		PreResignOwned: render(preResign),
		AllDemoted:     render(staticFRRHAOwnership19109{dataPrimary: false, rg0Primary: false, anyPrimary: false}),
	}
}
