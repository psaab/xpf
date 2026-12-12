package daemon

import (
	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
)

// staticFRRHAOwnership19109 supplies deterministic synthetic ownership answers to
// assembleFRRConfigOwned during graceful HA shutdown (#19109, #19122) without
// consulting the live cluster manager (which has already resigned by the time
// frr-stop runs). Pure boolean fields satisfy TestFRRRenderOwnershipReadsCensus19050.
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

// buildFRRGracefulShutdownWithdrawInput builds the all-owned, without-global,
// and all-demoted FRR renders needed by frr.Manager.StopWithGracefulWithdraw
// (#19109, #19122). It routes every render through assembleFRRConfigOwned on a
// minimal Daemon view (no DHCP/netlink queries) so the ownership dependency
// census (#19050) and canonical HA filtering stay single-sourced.
func (d *Daemon) buildFRRGracefulShutdownWithdrawInput(
	cfg *config.Config,
	preResignGlobalOwned, preResignAnyRGOwned bool,
) *frr.GracefulShutdownWithdrawInput {
	if d == nil || cfg == nil || cfg.Chassis.Cluster == nil || d.cluster == nil {
		return nil
	}
	peerCfg, _ := d.peerRAConfig(cfg)
	render := func(o frrHAOwnership) *frr.FullConfig {
		return (&Daemon{cluster: d.cluster}).assembleFRRConfigOwned(cfg, nil, [2][]netlink.Route{}, peerCfg, o)
	}
	return &frr.GracefulShutdownWithdrawInput{
		AllOwned:             render(staticFRRHAOwnership19109{dataPrimary: true, rg0Primary: true, anyPrimary: true}),
		WithoutGlobal:        render(staticFRRHAOwnership19109{dataPrimary: true, rg0Primary: false, anyPrimary: false}),
		AllDemoted:           render(staticFRRHAOwnership19109{dataPrimary: false, rg0Primary: false, anyPrimary: false}),
		PreResignGlobalOwned: preResignGlobalOwned,
		PreResignAnyRGOwned:  preResignAnyRGOwned,
	}
}
