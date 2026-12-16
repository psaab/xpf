package routing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// evpnExistingTargetResolver is an optional backend capability used by read-only
// paths (such as standby crash-orphan sweeps) to inspect already-present kernel
// twins without creating new netdevices (#20024, #20421).
type evpnExistingTargetResolver interface {
	ResolveExistingTargets(ctx context.Context, domains []EVPNLocalExportDomain) (map[uint32]EVPNLocalFDBTarget, error)
}

// ResolveExistingTargets inspects already-present Linux VXLAN/bridge/local-port
// twins for domains without creating missing netdevices (#20024, #20421).
func (NetlinkEVPNLocalFDBBackend) ResolveExistingTargets(
	ctx context.Context,
	domains []EVPNLocalExportDomain,
) (map[uint32]EVPNLocalFDBTarget, error) {
	targets, _, err := resolveExistingNetlinkEVPNTargets20024(ctx, domains)
	return targets, err
}

func resolveExistingNetlinkEVPNTargets20024(
	ctx context.Context,
	domains []EVPNLocalExportDomain,
) (map[uint32]EVPNLocalFDBTarget, map[uint32]*netlink.Vxlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if len(domains) == 0 {
		return nil, nil, nil
	}
	wantByVNI := make(map[uint32]EVPNLocalExportDomain, len(domains))
	for _, d := range domains {
		if d.VNI > 0 {
			wantByVNI[d.VNI] = d
		}
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	vxlanByVNI := make(map[uint32]*netlink.Vxlan, len(wantByVNI))
	portsByBridge := make(map[int][]netlink.Link)
	for _, l := range links {
		if l == nil {
			continue
		}
		attrs := l.Attrs()
		if attrs.MasterIndex > 0 {
			portsByBridge[attrs.MasterIndex] = append(portsByBridge[attrs.MasterIndex], l)
		}
		if vx, ok := l.(*netlink.Vxlan); ok && vx != nil {
			vni := uint32(vx.VxlanId)
			if _, want := wantByVNI[vni]; want && attrs.MasterIndex > 0 {
				vxlanByVNI[vni] = vx
			}
		}
	}

	targets := make(map[uint32]EVPNLocalFDBTarget, len(vxlanByVNI))
	for vni, vx := range vxlanByVNI {
		dom := wantByVNI[vni]
		brIdx := vx.Attrs().MasterIndex
		vxIdx := vx.Attrs().Index
		loc, dedicated := selectLocalExportPort19809(portsByBridge[brIdx], vxIdx, dom)
		if loc == nil {
			continue
		}
		targets[vni] = EVPNLocalFDBTarget{
			VNI:           vni,
			BridgeDomain:  dom.BridgeDomain,
			BridgeIfindex: brIdx,
			VxlanIfindex:  vxIdx,
			LocalIfindex:  loc.Attrs().Index,
			LocalPortName: loc.Attrs().Name,
			DedicatedPort: dedicated,
		}
	}
	return targets, vxlanByVNI, nil
}

func reconcileNetlinkEVPNTargets20024(
	ctx context.Context,
	domains []EVPNLocalExportDomain,
) (map[uint32]EVPNLocalFDBTarget, error) {
	targets, vxlanByVNI, err := resolveExistingNetlinkEVPNTargets20024(ctx, domains)
	if err != nil {
		return nil, err
	}
	if len(domains) == 0 {
		return targets, nil
	}
	sorted := make([]EVPNLocalExportDomain, 0, len(domains))
	seen := make(map[uint32]bool, len(domains))
	for _, d := range domains {
		if d.VNI > 0 && !seen[d.VNI] {
			seen[d.VNI] = true
			sorted = append(sorted, d)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].VNI < sorted[j].VNI })

	if targets == nil {
		targets = make(map[uint32]EVPNLocalFDBTarget, len(sorted))
	}
	var firstErr error
	for _, dom := range sorted {
		if _, ok := targets[dom.VNI]; ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t, err := ensureNetlinkEVPNLocalTwin20024(ctx, dom, vxlanByVNI[dom.VNI])
		if err != nil {
			slog.Warn("evpn local twin reconciliation failed",
				"bridge_domain", dom.BridgeDomain, "vni", dom.VNI, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		targets[dom.VNI] = t
	}
	if len(targets) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return targets, nil
}

// ensureNetlinkEVPNLocalTwin20024 declaratively creates or adopts the Linux
// kernel EVPN twin (`br<vni>`, `vx<vni>`, `bdl<vni>`) for dom so FRR zebra can
// originate local Type-2 MAC/IP routes without operator-precreated links (#20024).
func ensureNetlinkEVPNLocalTwin20024(
	ctx context.Context,
	dom EVPNLocalExportDomain,
	existingVx *netlink.Vxlan,
) (EVPNLocalFDBTarget, error) {
	if err := ctx.Err(); err != nil {
		return EVPNLocalFDBTarget{}, err
	}
	if dom.VNI == 0 || dom.VNI > 16777215 {
		return EVPNLocalFDBTarget{}, fmt.Errorf("invalid evpn vni %d for bridge-domain %q", dom.VNI, dom.BridgeDomain)
	}
	alias := evpnLocalTwinAliasPrefix + dom.BridgeDomain
	locName := fmt.Sprintf("bdl%d", dom.VNI)

	var (
		brLink netlink.Link
		vxLink *netlink.Vxlan
		err    error
	)

	if existingVx != nil && existingVx.Attrs().MasterIndex > 0 {
		// Operator already provisioned a VXLAN device enslaved to a bridge,
		// lacking only a local non-VXLAN port; adopt that bridge and add bdl<vni>.
		brLink, err = netlink.LinkByIndex(existingVx.Attrs().MasterIndex)
		if err != nil {
			return EVPNLocalFDBTarget{}, fmt.Errorf("lookup bridge master %d for vni %d: %w", existingVx.Attrs().MasterIndex, dom.VNI, err)
		}
		vxLink = existingVx
	} else {
		brName := fmt.Sprintf("br%d", dom.VNI)
		brLink, err = ensureEVPNBridgeLink20024(brName, alias)
		if err != nil {
			return EVPNLocalFDBTarget{}, err
		}
		vxName := fmt.Sprintf("vx%d", dom.VNI)
		vxLink, err = ensureEVPNVxlanLink20024(vxName, alias, dom, brLink)
		if err != nil {
			return EVPNLocalFDBTarget{}, err
		}
	}

	locLink, err := ensureEVPNLocalDummyPort20024(locName, alias, brLink)
	if err != nil {
		return EVPNLocalFDBTarget{}, err
	}

	return EVPNLocalFDBTarget{
		VNI:           dom.VNI,
		BridgeDomain:  dom.BridgeDomain,
		BridgeIfindex: brLink.Attrs().Index,
		VxlanIfindex:  vxLink.Attrs().Index,
		LocalIfindex:  locLink.Attrs().Index,
		LocalPortName: locLink.Attrs().Name,
		DedicatedPort: true,
	}, nil
}

func ensureEVPNBridgeLink20024(name, alias string) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		if !isLinkNotFound(err) && !errors.Is(err, unix.ENODEV) {
			return nil, fmt.Errorf("lookup bridge %s: %w", name, err)
		}
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if addErr := netlink.LinkAdd(br); addErr != nil && !errors.Is(addErr, unix.EEXIST) {
			return nil, fmt.Errorf("add bridge %s: %w", name, addErr)
		}
		link, err = netlink.LinkByName(name)
		if err != nil {
			return nil, fmt.Errorf("lookup created bridge %s: %w", name, err)
		}
	}
	if _, ok := link.(*netlink.Bridge); !ok {
		return nil, fmt.Errorf("link %s exists with type %T, expected bridge", name, link)
	}
	if link.Attrs().Alias == "" && alias != "" {
		_ = netlink.LinkSetAlias(link, alias)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, fmt.Errorf("set bridge %s up: %w", name, err)
	}
	return link, nil
}

func ensureEVPNVxlanLink20024(name, alias string, dom EVPNLocalExportDomain, brLink netlink.Link) (*netlink.Vxlan, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		if !isLinkNotFound(err) && !errors.Is(err, unix.ENODEV) {
			return nil, fmt.Errorf("lookup vxlan %s: %w", name, err)
		}
		dstPort := dom.DstPort
		if dstPort <= 0 {
			dstPort = 4789
		}
		var srcIP net.IP
		if dom.LocalVTEP.IsValid() && !dom.LocalVTEP.IsUnspecified() {
			srcIP = net.IP(dom.LocalVTEP.AsSlice())
		}
		vx := &netlink.Vxlan{
			LinkAttrs: netlink.LinkAttrs{Name: name},
			VxlanId:   int(dom.VNI),
			SrcAddr:   srcIP,
			Port:      dstPort,
			Learning:  false,
		}
		if addErr := netlink.LinkAdd(vx); addErr != nil && !errors.Is(addErr, unix.EEXIST) {
			return nil, fmt.Errorf("add vxlan %s (vni %d): %w", name, dom.VNI, addErr)
		}
		link, err = netlink.LinkByName(name)
		if err != nil {
			return nil, fmt.Errorf("lookup created vxlan %s: %w", name, err)
		}
	}
	vxLink, ok := link.(*netlink.Vxlan)
	if !ok {
		return nil, fmt.Errorf("link %s exists with type %T, expected vxlan", name, link)
	}
	if uint32(vxLink.VxlanId) != dom.VNI {
		return nil, fmt.Errorf("vxlan %s has vni %d, want %d", name, vxLink.VxlanId, dom.VNI)
	}
	if vxLink.Attrs().Alias == "" && alias != "" {
		_ = netlink.LinkSetAlias(vxLink, alias)
	}
	if vxLink.Attrs().MasterIndex != brLink.Attrs().Index {
		if err := netlink.LinkSetMaster(vxLink, brLink); err != nil {
			return nil, fmt.Errorf("enslave vxlan %s to bridge %s: %w", name, brLink.Attrs().Name, err)
		}
	}
	if err := netlink.LinkSetUp(vxLink); err != nil {
		return nil, fmt.Errorf("set vxlan %s up: %w", name, err)
	}
	return vxLink, nil
}

func ensureEVPNLocalDummyPort20024(name, alias string, brLink netlink.Link) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		if !isLinkNotFound(err) && !errors.Is(err, unix.ENODEV) {
			return nil, fmt.Errorf("lookup local port %s: %w", name, err)
		}
		loc := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if addErr := netlink.LinkAdd(loc); addErr != nil && !errors.Is(addErr, unix.EEXIST) {
			return nil, fmt.Errorf("add dummy port %s: %w", name, addErr)
		}
		link, err = netlink.LinkByName(name)
		if err != nil {
			return nil, fmt.Errorf("lookup created dummy port %s: %w", name, err)
		}
	}
	if _, isVx := link.(*netlink.Vxlan); isVx {
		return nil, fmt.Errorf("local port %s cannot be a vxlan device", name)
	}
	if link.Attrs().Alias == "" && alias != "" {
		_ = netlink.LinkSetAlias(link, alias)
	}
	if link.Attrs().MasterIndex != brLink.Attrs().Index {
		if err := netlink.LinkSetMaster(link, brLink); err != nil {
			return nil, fmt.Errorf("enslave local port %s to bridge %s: %w", name, brLink.Attrs().Name, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, fmt.Errorf("set local port %s up: %w", name, err)
	}
	return link, nil
}
