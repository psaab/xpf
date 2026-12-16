package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// LinuxBackend implements real Linux veth/memif pod wiring, flocked
// host-local IPAM, and xpfd Unix-socket dataplane port attach/detach.
type LinuxBackend struct {
	DefaultIPAMDir string
}

// NewLinuxBackend returns the production Linux CNI backend.
func NewLinuxBackend() *LinuxBackend {
	return &LinuxBackend{DefaultIPAMDir: "/run/xpf/cni-ipam"}
}

type ipamState struct {
	Allocations map[string]string `json:"allocations"`
}

func ipamStateFilename(network string) string {
	sum := sha256.Sum256([]byte(network))
	return sanitizeName(network) + "-" + hex.EncodeToString(sum[:6]) + ".json"
}

func (b *LinuxBackend) withIPAMLock(conf *NetConf, fn func(statePath string) error) error {
	dataDir := conf.IPAM.DataDir
	if dataDir == "" {
		dataDir = b.DefaultIPAMDir
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	statePath := filepath.Join(dataDir, ipamStateFilename(conf.Name))
	lockPath := statePath + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lf.Close() }()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()
	return fn(statePath)
}

func (b *LinuxBackend) AllocateIP(conf *NetConf, args CmdArgs) (netip.Prefix, bool, error) {
	if conf.IPAM.StaticIP != "" {
		pfx, err := netip.ParsePrefix(conf.IPAM.StaticIP)
		if err != nil {
			return netip.Prefix{}, false, fmt.Errorf("parse static ip %q: %w", conf.IPAM.StaticIP, err)
		}
		pfx = normalizePrefix(pfx)
		if conf.Gateway != "" {
			gwAddr, err := effectiveGateway(conf, pfx.Addr())
			if err != nil {
				return netip.Prefix{}, false, err
			}
			if pfx.Addr().Is6() != gwAddr.Is6() {
				return netip.Prefix{}, false, fmt.Errorf("static ip %s and gateway %s address family mismatch", pfx.Addr(), gwAddr)
			}
			if pfx.Addr() == gwAddr {
				return netip.Prefix{}, false, fmt.Errorf("static ip %s conflicts with configured gateway %s", pfx.Addr(), gwAddr)
			}
		}
		return pfx, false, nil
	}
	ranges, err := parseIPAMRanges(conf.IPAM)
	if err != nil {
		return netip.Prefix{}, false, err
	}
	rangeGWs := make([]netip.Addr, len(ranges))
	for i, r := range ranges {
		gwAddr, err := rangeEffectiveGateway(conf, r)
		if err != nil {
			return netip.Prefix{}, false, err
		}
		if gwAddr.IsValid() && r.Subnet.Addr().Is6() != gwAddr.Is6() {
			return netip.Prefix{}, false, fmt.Errorf("ipam range %d subnet %s and effective gateway %s address family mismatch", i, r.Subnet, gwAddr)
		}
		rangeGWs[i] = gwAddr
	}
	leaseKey := AttachmentKey(args.ContainerID, args.IfName)
	var assigned netip.Prefix
	preExisting := false
	err = b.withIPAMLock(conf, func(statePath string) error {
		st, err := loadIPAMStateStrict(statePath)
		if err != nil {
			return err
		}
		if existing, ok := st.Allocations[leaseKey]; ok {
			if pfx, err := netip.ParsePrefix(existing); err == nil {
				assigned = normalizePrefix(pfx)
				preExisting = true
				return nil
			}
		}
		used := map[netip.Addr]bool{}
		for _, v := range st.Allocations {
			if pfx, err := netip.ParsePrefix(v); err == nil {
				used[pfx.Addr().Unmap()] = true
			}
		}
		for i, r := range ranges {
			gwAddr := rangeGWs[i]
			cand := r.Subnet.Addr().Next().Next() // skip network address and .1 gateway
			for cand.IsValid() && r.Subnet.Contains(cand) {
				if !isIPv4Broadcast(r.Subnet, cand) && !used[cand] && (!gwAddr.IsValid() || cand != gwAddr) {
					pfx := netip.PrefixFrom(cand, r.Subnet.Bits())
					st.Allocations[leaseKey] = pfx.String()
					if err := saveIPAMStateAtomic(statePath, st); err != nil {
						return err
					}
					assigned = pfx
					return nil
				}
				cand = cand.Next()
			}
		}
		if len(ranges) == 1 {
			return fmt.Errorf("ipam subnet %s exhausted", ranges[0].Subnet)
		}
		return fmt.Errorf("ipam ranges exhausted (%d configured)", len(ranges))
	})
	return assigned, preExisting, err
}

func (b *LinuxBackend) ReleaseIP(conf *NetConf, args CmdArgs) error {
	if conf.IPAM.StaticIP != "" {
		return nil
	}
	leaseKey := AttachmentKey(args.ContainerID, args.IfName)
	return b.withIPAMLock(conf, func(statePath string) error {
		st, err := loadIPAMStateStrict(statePath)
		if err != nil {
			return err
		}
		if _, ok := st.Allocations[leaseKey]; !ok {
			return nil
		}
		delete(st.Allocations, leaseKey)
		return saveIPAMStateAtomic(statePath, st)
	})
}

func isIPv4Broadcast(subnet netip.Prefix, addr netip.Addr) bool {
	if !addr.Is4() || subnet.Bits() >= 31 {
		return false
	}
	raw := subnet.Addr().As4()
	hostMask := ^uint32(0) >> uint(subnet.Bits())
	base := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	bcast := base | hostMask
	a := addr.As4()
	val := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	return val == bcast
}

func isLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV)
}

func deleteLinkConfirmAbsent(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		if isLinkNotFound(err) {
			return nil
		}
		return errors.Join(errHostLinkRetained, fmt.Errorf("lookup link %q for rollback: %w", name, err))
	}
	if err := netlink.LinkDel(l); err != nil && !isLinkNotFound(err) {
		return errors.Join(errHostLinkRetained, fmt.Errorf("rollback link %q: %w", name, err))
	}
	return nil
}

func (b *LinuxBackend) WirePod(conf *NetConf, args CmdArgs, podIP netip.Prefix) (PodWireResult, error) {
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	gwAddr, err := effectiveGateway(conf, podIP.Addr())
	if err != nil {
		return PodWireResult{}, err
	}
	if podIP.Addr().Is6() != gwAddr.Is6() {
		return PodWireResult{}, fmt.Errorf("pod IP %s and gateway %s address family mismatch", podIP.Addr(), gwAddr)
	}
	if podIP.Addr().Unmap() == gwAddr.Unmap() {
		return PodWireResult{}, fmt.Errorf("pod IP %s conflicts with configured gateway %s", podIP.Addr().Unmap(), gwAddr.Unmap())
	}
	if conf.Mode == "memif" {
		return wireMemifPod(conf, hostIf)
	}
	hostMAC, podMAC, err := wireVethInPodNS(conf, args, hostIf, podIP, gwAddr)
	if err != nil {
		return PodWireResult{}, err
	}
	if err := configureHostVeth(hostIf); err != nil {
		if rbErr := deleteLinkConfirmAbsent(hostIf); rbErr != nil {
			return PodWireResult{}, errors.Join(err, rbErr)
		}
		return PodWireResult{}, err
	}
	return PodWireResult{HostIfName: hostIf, HostMAC: hostMAC, PodMAC: podMAC}, nil
}

func wireMemifPod(conf *NetConf, hostIf string) (PodWireResult, error) {
	if err := os.MkdirAll(conf.MemifDir, 0o700); err != nil {
		return PodWireResult{}, err
	}
	return PodWireResult{
		HostIfName: hostIf,
		MemifSock:  filepath.Join(conf.MemifDir, hostIf+".sock"),
	}, nil
}

func wireVethInPodNS(conf *NetConf, args CmdArgs, hostIf string, podIP netip.Prefix, gwAddr netip.Addr) (string, string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		return "", "", fmt.Errorf("get host netns: %w", err)
	}
	defer func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
	}()

	podNS, err := netns.GetFromPath(args.Netns)
	if err != nil {
		return "", "", fmt.Errorf("open pod netns %q: %w", args.Netns, err)
	}
	defer func() { _ = podNS.Close() }()

	if err := netns.Set(podNS); err != nil {
		return "", "", fmt.Errorf("enter pod netns: %w", err)
	}

	la := netlink.NewLinkAttrs()
	la.Name = args.IfName
	la.MTU = conf.MTU
	veth := &netlink.Veth{LinkAttrs: la, PeerName: hostIf}
	if err := netlink.LinkAdd(veth); err != nil {
		if errors.Is(err, unix.EEXIST) || os.IsExist(err) {
			return "", "", errors.Join(errHostLinkRetained, fmt.Errorf("create veth %s/%s: %w", args.IfName, hostIf, err))
		}
		return "", "", fmt.Errorf("create veth %s/%s: %w", args.IfName, hostIf, err)
	}

	hostLink, err := netlink.LinkByName(hostIf)
	if err != nil {
		if rbErr := deleteLinkConfirmAbsent(args.IfName); rbErr != nil {
			return "", "", errors.Join(err, rbErr)
		}
		return "", "", err
	}
	hostMAC := hostLink.Attrs().HardwareAddr.String()
	if err := netlink.LinkSetNsFd(hostLink, int(origNS)); err != nil {
		if rbErr := deleteLinkConfirmAbsent(args.IfName); rbErr != nil {
			return "", "", errors.Join(fmt.Errorf("move host veth to host netns: %w", err), rbErr)
		}
		return "", "", fmt.Errorf("move host veth to host netns: %w", err)
	}

	podLink, err := netlink.LinkByName(args.IfName)
	if err != nil {
		if rbErr := deleteLinkConfirmAbsent(args.IfName); rbErr != nil {
			return "", "", errors.Join(err, rbErr)
		}
		// Host peer was already moved to origNS; confirm its removal there too.
		if setErr := netns.Set(origNS); setErr != nil {
			return "", "", errors.Join(err, errHostLinkRetained, fmt.Errorf("return to host netns for rollback: %w", setErr))
		}
		if rbErr := deleteLinkConfirmAbsent(hostIf); rbErr != nil {
			return "", "", errors.Join(err, rbErr)
		}
		return "", "", err
	}
	podMAC := podLink.Attrs().HardwareAddr.String()
	if err := configurePodLink(podLink, podIP, gwAddr); err != nil {
		if delErr := netlink.LinkDel(podLink); delErr != nil && !isLinkNotFound(delErr) {
			return "", "", errors.Join(err, errHostLinkRetained, fmt.Errorf("rollback pod veth %q: %w", args.IfName, delErr))
		}
		return "", "", err
	}
	return hostMAC, podMAC, nil
}

func podLinkNetlinkAddr(podIP netip.Prefix) *netlink.Addr {
	installed := installedPodPrefix(podIP)
	bits := installed.Bits()
	addr := &netlink.Addr{
		IPNet: &net.IPNet{IP: installed.Addr().AsSlice(), Mask: net.CIDRMask(bits, bits)},
	}
	if installed.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD
	}
	return addr
}

func podLinkNetlinkRoutes(linkIndex int, gwAddr netip.Addr) (*netlink.Route, *netlink.Route) {
	gw := gwAddr.Unmap()
	gwRoute := &netlink.Route{
		LinkIndex: linkIndex,
		Dst:       &net.IPNet{IP: gw.AsSlice(), Mask: net.CIDRMask(gw.BitLen(), gw.BitLen())},
		Scope:     netlink.SCOPE_LINK,
	}
	defaultDst := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	if gw.Is6() {
		defaultDst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	}
	defRoute := &netlink.Route{
		LinkIndex: linkIndex,
		Dst:       defaultDst,
		Gw:        net.IP(gw.AsSlice()),
	}
	return gwRoute, defRoute
}

func configurePodLink(podLink netlink.Link, podIP netip.Prefix, gwAddr netip.Addr) error {
	if err := netlink.LinkSetUp(podLink); err != nil {
		return err
	}
	if err := netlink.AddrAdd(podLink, podLinkNetlinkAddr(podIP)); err != nil {
		return fmt.Errorf("add pod addr: %w", err)
	}
	gwRoute, defRoute := podLinkNetlinkRoutes(podLink.Attrs().Index, gwAddr)
	if err := netlink.RouteAdd(gwRoute); err != nil && !os.IsExist(err) {
		return fmt.Errorf("add onlink gw route: %w", err)
	}
	if err := netlink.RouteAdd(defRoute); err != nil && !os.IsExist(err) {
		return fmt.Errorf("add default route: %w", err)
	}
	return nil
}

func configureHostVeth(hostIf string) error {
	hl, err := netlink.LinkByName(hostIf)
	if err != nil {
		return fmt.Errorf("lookup host veth %q: %w", hostIf, err)
	}
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+hostIf+"/forwarding", []byte("0"), 0)
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+hostIf+"/forwarding", []byte("0"), 0)
	if err := netlink.LinkSetUp(hl); err != nil {
		return fmt.Errorf("bring up host veth %q: %w", hostIf, err)
	}
	return nil
}

func (b *LinuxBackend) lookupLease(conf *NetConf, args CmdArgs) (*netip.Prefix, error) {
	if conf.IPAM.StaticIP != "" {
		pfx, err := netip.ParsePrefix(conf.IPAM.StaticIP)
		if err != nil {
			return nil, fmt.Errorf("parse static ip %q: %w", conf.IPAM.StaticIP, err)
		}
		return &pfx, nil
	}
	leaseKey := AttachmentKey(args.ContainerID, args.IfName)
	var found *netip.Prefix
	err := b.withIPAMLock(conf, func(statePath string) error {
		st, err := loadIPAMStateStrict(statePath)
		if err != nil {
			return err
		}
		raw, ok := st.Allocations[leaseKey]
		if !ok {
			return nil
		}
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("parse retained lease %q: %w", raw, err)
		}
		found = &pfx
		return nil
	})
	return found, err
}

func ipNetToPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, bits := n.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	if addr.Is4() && bits == 128 && ones >= 96 {
		ones -= 96
		bits = 32
	}
	if bits != addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones), true
}

func routeIsDefault(r netlink.Route, isV6 bool) bool {
	if r.Dst == nil {
		return true
	}
	ones, bits := r.Dst.Mask.Size()
	wantBits := 32
	if isV6 {
		wantBits = 128
	}
	if ones != 0 || bits != wantBits {
		return false
	}
	return r.Dst.IP == nil || r.Dst.IP.IsUnspecified()
}

func verifyPodLinkState(linkIndex int, addrs []netlink.Addr, routes []netlink.Route, want expectedPodState) error {
	hasAddr := false
	for _, a := range addrs {
		if pfx, ok := ipNetToPrefix(a.IPNet); ok && pfx == want.PodIP {
			hasAddr = true
			break
		}
	}
	if !hasAddr {
		return fmt.Errorf("pod interface missing expected address %s", want.PodIP)
	}

	gwHost := netip.PrefixFrom(want.Gateway, want.Gateway.BitLen())
	isV6 := want.PodIP.Addr().Is6()
	hasGWRoute := false
	hasDefaultRoute := false
	for _, r := range routes {
		if r.LinkIndex != linkIndex {
			continue
		}
		if r.Dst != nil {
			if dstPfx, ok := ipNetToPrefix(r.Dst); ok && dstPfx == gwHost {
				if r.Gw == nil || r.Gw.IsUnspecified() {
					hasGWRoute = true
				}
			}
		}
		if routeIsDefault(r, isV6) && len(r.Gw) > 0 {
			if gw, ok := netip.AddrFromSlice(r.Gw); ok && gw.Unmap() == want.Gateway {
				hasDefaultRoute = true
			}
		}
	}
	if !hasGWRoute {
		return fmt.Errorf("pod interface missing on-link gateway route %s", gwHost)
	}
	if !hasDefaultRoute {
		return fmt.Errorf("pod interface missing default route via %s", want.Gateway)
	}
	return nil
}

func (b *LinuxBackend) CheckPod(conf *NetConf, args CmdArgs) error {
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	if conf.Mode == "memif" {
		sock := filepath.Join(conf.MemifDir, hostIf+".sock")
		if _, err := os.Stat(sock); err != nil {
			return fmt.Errorf("memif socket %q missing: %w", sock, err)
		}
		if conf.Socket != "" {
			var lease *netip.Prefix
			if conf.IPAM.StaticIP == "" && (conf.IPAM.Subnet != "" || len(conf.IPAM.Ranges) > 0) {
				var err error
				lease, err = b.lookupLease(conf, args)
				if err != nil {
					return fmt.Errorf("lookup ipam lease: %w", err)
				}
			}
			want, err := resolveExpectedPodState(conf, args, lease)
			if err != nil {
				return err
			}
			if err := b.ensureDaemonAttachment(conf, hostIf, want.PodIP, PodWireResult{MemifSock: sock}); err != nil {
				return err
			}
		}
		return nil
	}
	var lease *netip.Prefix
	hasFileIPAM := conf.IPAM.StaticIP == "" && (conf.IPAM.Subnet != "" || len(conf.IPAM.Ranges) > 0)
	if conf.PrevResult == nil || hasFileIPAM {
		var err error
		lease, err = b.lookupLease(conf, args)
		if err != nil {
			return fmt.Errorf("lookup ipam lease: %w", err)
		}
	}
	want, err := resolveExpectedPodState(conf, args, lease)
	if err != nil {
		return err
	}
	if hasFileIPAM {
		if lease == nil || !lease.IsValid() {
			return fmt.Errorf("retained IPAM lease missing for attachment %s/%s", args.ContainerID, args.IfName)
		}
		if lease.Addr().Unmap() != want.PodIP.Addr().Unmap() {
			return fmt.Errorf("retained IPAM lease %s disagrees with expected pod IP %s", lease.Addr().Unmap(), want.PodIP.Addr().Unmap())
		}
	}
	hl, err := netlink.LinkByName(hostIf)
	if err != nil {
		return fmt.Errorf("host veth %q missing: %w", hostIf, err)
	}
	if hl.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("host veth %q is not UP", hostIf)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		return err
	}
	defer func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
	}()
	podNS, err := netns.GetFromPath(args.Netns)
	if err != nil {
		return fmt.Errorf("open pod netns %q: %w", args.Netns, err)
	}
	defer func() { _ = podNS.Close() }()
	if err := netns.Set(podNS); err != nil {
		return err
	}
	pl, err := netlink.LinkByName(args.IfName)
	if err != nil {
		return fmt.Errorf("pod interface %q missing in netns: %w", args.IfName, err)
	}
	if pl.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("pod interface %q is not UP", args.IfName)
	}
	family := netlink.FAMILY_V4
	if want.PodIP.Addr().Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := netlink.AddrList(pl, family)
	if err != nil {
		return fmt.Errorf("list pod addresses: %w", err)
	}
	routes, err := netlink.RouteList(pl, family)
	if err != nil {
		return fmt.Errorf("list pod routes: %w", err)
	}
	if err := verifyPodLinkState(pl.Attrs().Index, addrs, routes, want); err != nil {
		return err
	}
	if conf.Socket != "" {
		if err := b.ensureDaemonAttachment(conf, hostIf, want.PodIP, PodWireResult{}); err != nil {
			return err
		}
	}
	return nil
}

func (b *LinuxBackend) TeardownPod(conf *NetConf, args CmdArgs) error {
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	if conf.Mode == "memif" {
		err := os.Remove(filepath.Join(conf.MemifDir, hostIf+".sock"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	l, err := netlink.LinkByName(hostIf)
	if err != nil {
		if isLinkNotFound(err) {
			return nil
		}
		return err
	}
	if err := netlink.LinkDel(l); err != nil && !isLinkNotFound(err) {
		return err
	}
	return nil
}

type attachPortRequest struct {
	HostIf    string `json:"host_if"`
	Mode      string `json:"mode"`
	PodIP     string `json:"pod_ip"`
	Gateway   string `json:"gateway"`
	Zone      string `json:"zone,omitempty"`
	VRF       string `json:"vrf,omitempty"`
	MemifSock string `json:"memif_sock,omitempty"`
}

// AttachDataplane notifies the local xpfd Unix control socket (Phase-1 CNI
// daemon attachment contract; endpoint served when xpfd CNI API is enabled).
func (b *LinuxBackend) AttachDataplane(conf *NetConf, hostIf string, podIP netip.Prefix, wire PodWireResult) error {
	gwAddr, err := effectiveGateway(conf, podIP.Addr())
	if err != nil {
		return err
	}
	body, err := json.Marshal(attachPortRequest{
		HostIf:    hostIf,
		Mode:      conf.Mode,
		PodIP:     podIP.Addr().Unmap().String(),
		Gateway:   gwAddr.String(),
		Zone:      conf.Zone,
		VRF:       conf.VRF,
		MemifSock: wire.MemifSock,
	})
	if err != nil {
		return err
	}
	return unixHTTPJSON(conf.Socket, http.MethodPost, "/api/v1/cni/attach", body)
}

func (b *LinuxBackend) DetachDataplane(conf *NetConf, hostIf string) error {
	body, err := json.Marshal(map[string]string{"host_if": hostIf})
	if err != nil {
		return err
	}
	return unixHTTPJSON(conf.Socket, http.MethodPost, "/api/v1/cni/detach", body)
}

type daemonCNIPortEntry struct {
	HostIf string `json:"host_if"`
	PodIP  string `json:"pod_ip"`
}

type daemonCNIPortsResponse struct {
	Success bool                 `json:"success"`
	Data    []daemonCNIPortEntry `json:"data"`
	Error   string               `json:"error,omitempty"`
}

// ensureDaemonAttachment queries xpfd GET /api/v1/cni/ports during CNI CHECK
// and re-attaches the pod port + host route if missing or drifted (for example
// after an xpfd restart) (#20040).
func (b *LinuxBackend) ensureDaemonAttachment(conf *NetConf, hostIf string, podIP netip.Prefix, wire PodWireResult) error {
	raw, err := unixHTTPGet(conf.Socket, "/api/v1/cni/ports")
	if err != nil {
		return fmt.Errorf("query xpfd CNI ports: %w", err)
	}
	var resp daemonCNIPortsResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("decode xpfd CNI ports response: %w", err)
	}
	wantIP := podIP.Addr().Unmap().String()
	for _, p := range resp.Data {
		if p.HostIf == hostIf && p.PodIP == wantIP {
			return nil
		}
	}
	if err := b.AttachDataplane(conf, hostIf, podIP, wire); err != nil {
		return fmt.Errorf("repair missing xpfd CNI attachment for %s (%s): %w", hostIf, wantIP, err)
	}
	return nil
}

func unixHTTPGet(sockPath, path string) ([]byte, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	req, err := http.NewRequest(http.MethodGet, "http://xpf"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("xpfd GET %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// daemonRejectionError distinguishes an explicit HTTP error returned by a
// reachable xpfd control API from a transport/socket error when xpfd is down
// (#20041).
type daemonRejectionError struct {
	method     string
	path       string
	statusCode int
	body       string
}

func (e *daemonRejectionError) Error() string {
	return fmt.Sprintf("xpfd %s %s returned HTTP %d: %s", e.method, e.path, e.statusCode, e.body)
}

func unixHTTPJSON(sockPath, method, path string, body []byte) error {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	req, err := http.NewRequest(method, "http://xpf"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return &daemonRejectionError{
			method:     method,
			path:       path,
			statusCode: resp.StatusCode,
			body:       strings.TrimSpace(string(snippet)),
		}
	}
	return nil
}

func loadIPAMStateStrict(path string) (ipamState, error) {
	st := ipamState{Allocations: map[string]string{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read ipam state %q: %w", path, err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("decode ipam state %q: %w", path, err)
	}
	if st.Allocations == nil {
		st.Allocations = map[string]string{}
	}
	return st, nil
}

func saveIPAMStateAtomic(path string, st ipamState) error {
	dir := filepath.Dir(path)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	var rb [8]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%d.%s", filepath.Base(path), os.Getpid(), hex.EncodeToString(rb[:])))
	fd, err := unix.Open(tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
