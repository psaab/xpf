// Package lcp implements the optional Linux Control Plane (LCP) TAP mirror for
// kernel-bypass ports (DPDK / direct mlx5 verbs).
package lcp

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ErrShutdown is returned by Read and Write once Shutdown has been called.
var ErrShutdown = errors.New("lcp: tap shut down")

// TapDevice abstracts a Linux TAP twin so LCP mirroring can be tested without
// requiring /dev/net/tun or CAP_NET_ADMIN.
type TapDevice interface {
	Name() string
	SetMAC(mac [6]byte) error
	SetMTU(mtu int) error
	AddAddr(p netip.Prefix) error
	DelAddr(p netip.Prefix) error
	EnsureVLANSubif(vid uint16, mtu int, addrs []netip.Prefix) error
	SetCarrier(up bool) error
	Up() error
	Read(buf []byte) (int, error)
	Write(frame []byte) (int, error)
	Shutdown()
	Close() error
}

// LinuxTAP wraps a raw /dev/net/tun (IFF_TAP|IFF_NO_PI) descriptor with an
// eventfd wakeup and RWMutex FD lifecycle protection so Shutdown/Close never
// race active Read/Write/ioctl callers.
type LinuxTAP struct {
	ioMu         sync.RWMutex
	shutdownOnce sync.Once
	fd           int
	evfd         int
	name         string
	link         netlink.Link
	down         atomic.Bool
}

type tunIfReq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [40 - unix.IFNAMSIZ - 2]byte
}

// OpenLinuxTAP creates a non-persistent Linux TAP device named name.
func OpenLinuxTAP(name string) (*LinuxTAP, error) {
	if len(name) == 0 || len(name) >= unix.IFNAMSIZ || strings.ContainsAny(name, "%/\\ \t\r\n") {
		return nil, fmt.Errorf("lcp: invalid tap name %q", name)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("lcp: open /dev/net/tun: %w", err)
	}
	var req tunIfReq
	copy(req.Name[:], name)
	req.Flags = unix.IFF_TAP | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lcp: TUNSETIFF %q: %w", name, errno)
	}
	assigned := string(bytes.TrimRight(req.Name[:], "\x00"))
	if assigned == "" {
		assigned = name
	}
	evfd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lcp: eventfd %q: %w", assigned, err)
	}
	link, err := netlink.LinkByName(assigned)
	if err != nil {
		_ = unix.Close(fd)
		_ = unix.Close(evfd)
		return nil, fmt.Errorf("lcp: lookup link %q: %w", assigned, err)
	}
	return &LinuxTAP{fd: fd, evfd: evfd, name: assigned, link: link}, nil
}

func (t *LinuxTAP) Name() string { return t.name }

func (t *LinuxTAP) SetMAC(mac [6]byte) error {
	return netlink.LinkSetHardwareAddr(t.link, net.HardwareAddr(mac[:]))
}

func (t *LinuxTAP) SetMTU(mtu int) error {
	if mtu <= 0 {
		return nil
	}
	return netlink.LinkSetMTU(t.link, mtu)
}

func (t *LinuxTAP) Up() error {
	_ = disableIPv6DAD(t.name)
	_ = keepAddrOnDown(t.name)
	return netlink.LinkSetUp(t.link)
}

func (t *LinuxTAP) AddAddr(p netip.Prefix) error {
	return replaceLinkAddr(t.link, p)
}

func (t *LinuxTAP) DelAddr(p netip.Prefix) error {
	ipnet := prefixToIPNet(p)
	return netlink.AddrDel(t.link, &netlink.Addr{IPNet: ipnet})
}

func (t *LinuxTAP) EnsureVLANSubif(vid uint16, mtu int, addrs []netip.Prefix) error {
	subName := fmt.Sprintf("%s.%d", t.name, vid)
	if len(subName) >= unix.IFNAMSIZ {
		return fmt.Errorf("lcp: vlan subif name %q exceeds IFNAMSIZ", subName)
	}
	sub, err := netlink.LinkByName(subName)
	if err == nil {
		v, ok := sub.(*netlink.Vlan)
		if !ok || v.ParentIndex != t.link.Attrs().Index || v.VlanId != int(vid) {
			return fmt.Errorf("lcp: existing link %q is not VLAN %d on parent %s", subName, vid, t.name)
		}
	} else {
		vlan := &netlink.Vlan{
			LinkAttrs: netlink.LinkAttrs{
				Name:        subName,
				ParentIndex: t.link.Attrs().Index,
				MTU:         mtu,
			},
			VlanId:       int(vid),
			VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
		}
		if err := netlink.LinkAdd(vlan); err != nil {
			return fmt.Errorf("lcp: add vlan subif %q: %w", subName, err)
		}
		sub, err = netlink.LinkByName(subName)
		if err != nil {
			return err
		}
	}
	if mtu > 0 {
		if err := netlink.LinkSetMTU(sub, mtu); err != nil {
			return err
		}
	}
	_ = disableIPv6DAD(subName)
	_ = keepAddrOnDown(subName)
	if err := netlink.LinkSetUp(sub); err != nil {
		return err
	}
	for _, p := range addrs {
		if err := replaceLinkAddr(sub, p); err != nil {
			return err
		}
	}
	return nil
}

func (t *LinuxTAP) SetCarrier(up bool) error {
	t.ioMu.RLock()
	defer t.ioMu.RUnlock()
	if t.down.Load() || t.fd < 0 {
		return ErrShutdown
	}
	var val uint32
	if up {
		val = 1
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(t.fd), uintptr(unix.TUNSETCARRIER), uintptr(unsafe.Pointer(&val))); errno != 0 {
		return fmt.Errorf("lcp: TUNSETCARRIER %q: %w", t.name, errno)
	}
	return nil
}

func (t *LinuxTAP) Read(buf []byte) (int, error) {
	for {
		t.ioMu.RLock()
		if t.down.Load() || t.fd < 0 || t.evfd < 0 {
			t.ioMu.RUnlock()
			return 0, ErrShutdown
		}
		n, err := unix.Read(t.fd, buf)
		if err == nil {
			t.ioMu.RUnlock()
			return n, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
			t.ioMu.RUnlock()
			return 0, err
		}
		fds := []unix.PollFd{
			{Fd: int32(t.fd), Events: unix.POLLIN},
			{Fd: int32(t.evfd), Events: unix.POLLIN},
		}
		_, pollErr := unix.Poll(fds, -1)
		t.ioMu.RUnlock()
		if pollErr != nil {
			if errors.Is(pollErr, unix.EINTR) {
				continue
			}
			return 0, pollErr
		}
		if fds[1].Revents != 0 || t.down.Load() {
			return 0, ErrShutdown
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return 0, fmt.Errorf("lcp: tap %q poll error revents=%#x", t.name, fds[0].Revents)
		}
	}
}

func (t *LinuxTAP) Write(frame []byte) (int, error) {
	t.ioMu.RLock()
	defer t.ioMu.RUnlock()
	if t.down.Load() || t.fd < 0 {
		return 0, ErrShutdown
	}
	return unix.Write(t.fd, frame)
}

func (t *LinuxTAP) Shutdown() {
	t.shutdownOnce.Do(func() {
		t.down.Store(true)
		t.ioMu.RLock()
		defer t.ioMu.RUnlock()
		if t.evfd >= 0 {
			var one [8]byte
			one[0] = 1
			_, _ = unix.Write(t.evfd, one[:])
		}
	})
}

func (t *LinuxTAP) Close() error {
	t.Shutdown()
	t.ioMu.Lock()
	defer t.ioMu.Unlock()
	var err1, err2 error
	if t.fd >= 0 {
		err1 = unix.Close(t.fd)
		t.fd = -1
	}
	if t.evfd >= 0 {
		err2 = unix.Close(t.evfd)
		t.evfd = -1
	}
	return errors.Join(err1, err2)
}

func replaceLinkAddr(link netlink.Link, p netip.Prefix) error {
	addr := &netlink.Addr{IPNet: prefixToIPNet(p)}
	if p.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD
	}
	return netlink.AddrReplace(link, addr)
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   p.Addr().AsSlice(),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}

func disableIPv6DAD(dev string) error {
	err := os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/accept_dad", []byte("0"), 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func keepAddrOnDown(dev string) error {
	err := os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/keep_addr_on_down", []byte("1"), 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
