package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

const defaultTailscaleTunMTU = 1280

// tailscaleLinkOps abstracts netlink operations for Tailscale logical TUN
// provisioning (#19970) so unit tests never mutate host kernel interfaces.
type tailscaleLinkOps interface {
	LinkByName(name string) (netlink.Link, error)
	LinkAdd(link netlink.Link) error
	LinkSetMTU(link netlink.Link, mtu int) error
	LinkSetUp(link netlink.Link) error
	LinkSetMaster(link netlink.Link, master netlink.Link) error
	LinkSetNoMaster(link netlink.Link) error
}

type netlinkTailscaleLinkOps struct{}

func (netlinkTailscaleLinkOps) LinkByName(name string) (netlink.Link, error) {
	return netlink.LinkByName(name)
}

func (netlinkTailscaleLinkOps) LinkAdd(link netlink.Link) error {
	return netlink.LinkAdd(link)
}

func (netlinkTailscaleLinkOps) LinkSetMTU(link netlink.Link, mtu int) error {
	return netlink.LinkSetMTU(link, mtu)
}

func (netlinkTailscaleLinkOps) LinkSetUp(link netlink.Link) error {
	return netlink.LinkSetUp(link)
}

func (netlinkTailscaleLinkOps) LinkSetMaster(link netlink.Link, master netlink.Link) error {
	return netlink.LinkSetMaster(link, master)
}

func (netlinkTailscaleLinkOps) LinkSetNoMaster(link netlink.Link) error {
	return netlink.LinkSetNoMaster(link)
}

var (
	tailscaleLinkOpsMu sync.RWMutex
	tailscaleLinkOpsFn tailscaleLinkOps = netlinkTailscaleLinkOps{}
)

func activeTailscaleLinkOps() tailscaleLinkOps {
	tailscaleLinkOpsMu.RLock()
	ops := tailscaleLinkOpsFn
	tailscaleLinkOpsMu.RUnlock()
	if ops == nil {
		return netlinkTailscaleLinkOps{}
	}
	return ops
}

func isTailscaleLinkNotFound(err error) bool {
	if err == nil {
		return false
	}
	var nf netlink.LinkNotFoundError
	return errors.As(err, &nf) || errors.Is(err, syscall.ENOENT) || errors.Is(err, os.ErrNotExist)
}

// ensureTailscaleLogicalLink creates (or reuses) the persistent TUN logical
// interface (default ts0) required for Tailscale route installation and AF_XDP
// logical-ingress decapsulation (#19970), mirroring WireGuard TUN provisioning
// in pkg/routing/tunnel_wireguard.go.
func ensureTailscaleLogicalLink(tc *config.TailscaleConfig, ops tailscaleLinkOps) (int, error) {
	if tc == nil {
		return 0, nil
	}
	if ops == nil {
		ops = activeTailscaleLinkOps()
	}
	name := strings.TrimSpace(tc.Interface)
	if name == "" {
		name = "ts0"
	}

	link, err := ops.LinkByName(name)
	created := false
	if err != nil {
		if !isTailscaleLinkNotFound(err) {
			return 0, fmt.Errorf("tailscale lookup logical interface %q: %w", name, err)
		}
		tun := &netlink.Tuntap{
			LinkAttrs:  netlink.LinkAttrs{Name: name, MTU: defaultTailscaleTunMTU},
			Mode:       netlink.TUNTAP_MODE_TUN,
			Flags:      netlink.TUNTAP_NO_PI,
			Queues:     1,
			NonPersist: false,
		}
		if addErr := ops.LinkAdd(tun); addErr != nil {
			// Handle concurrent creation race cleanly by re-checking LinkByName.
			if existing, reErr := ops.LinkByName(name); reErr == nil && existing != nil {
				link = existing
			} else {
				return 0, fmt.Errorf("tailscale create logical interface %q: %w", name, addErr)
			}
		} else {
			created = true
			for _, f := range tun.Fds {
				if f != nil {
					_ = f.Close()
				}
			}
			// Re-fetch to capture the kernel-assigned ifindex.
			if fetched, fErr := ops.LinkByName(name); fErr == nil && fetched != nil {
				link = fetched
			} else {
				link = tun
			}
			slog.Info("tailscale logical interface created", "interface", name, "ifindex", link.Attrs().Index, "mtu", defaultTailscaleTunMTU)
		}
	}

	if !created {
		if tuntap, ok := link.(*netlink.Tuntap); !ok || tuntap.Mode != netlink.TUNTAP_MODE_TUN {
			return link.Attrs().Index, fmt.Errorf("tailscale logical interface %q exists with type %q (expected tun)", name, link.Type())
		}
	}

	if created || link.Attrs().MTU != defaultTailscaleTunMTU {
		if mtuErr := ops.LinkSetMTU(link, defaultTailscaleTunMTU); mtuErr != nil {
			return link.Attrs().Index, fmt.Errorf("tailscale set logical interface %q mtu %d: %w", name, defaultTailscaleTunMTU, mtuErr)
		}
	}

	ri := strings.TrimSpace(tc.RoutingInstance)
	if ri != "" && ri != "main" && ri != "default" && ri != "inet.0" && ri != "inet6.0" {
		vrfName := ri
		if !strings.HasPrefix(vrfName, "vrf-") {
			vrfName = "vrf-" + ri
		}
		vrfLink, vErr := ops.LinkByName(vrfName)
		if vErr != nil && vrfName != ri {
			vrfLink, vErr = ops.LinkByName(ri)
		}
		if vErr != nil || vrfLink == nil {
			return link.Attrs().Index, fmt.Errorf("tailscale lookup VRF %q for logical interface %q: %w", ri, name, vErr)
		}
		if link.Attrs().MasterIndex != vrfLink.Attrs().Index {
			if mErr := ops.LinkSetMaster(link, vrfLink); mErr != nil {
				return link.Attrs().Index, fmt.Errorf("tailscale bind logical interface %q to VRF %q: %w", name, vrfLink.Attrs().Name, mErr)
			}
		}
	} else if link.Attrs().MasterIndex > 0 {
		if nmErr := ops.LinkSetNoMaster(link); nmErr != nil {
			return link.Attrs().Index, fmt.Errorf("tailscale unbind logical interface %q from VRF: %w", name, nmErr)
		}
	}

	if upErr := ops.LinkSetUp(link); upErr != nil {
		return link.Attrs().Index, fmt.Errorf("tailscale bring up logical interface %q: %w", name, upErr)
	}
	return link.Attrs().Index, nil
}
