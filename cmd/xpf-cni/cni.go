// Command xpf-cni is a spec-compliant Kubernetes CNI plugin (0.3.1/0.4.0/1.0.0)
// that wires pod network interfaces (veth or zero-copy memif) directly into
// the xpf dataplane zones/VRFs.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultSocket   = "/run/xpf/api.sock"
	defaultGateway  = "169.254.1.1"
	defaultMTU      = 1500
	defaultMode     = "veth"
	defaultMemifDir = "/run/xpf/memif"
)

var supportedCNIVersions = []string{"0.3.1", "0.4.0", "1.0.0"}

// errHostLinkRetained indicates WirePod failed after creating/configuring a
// pod/host link and could not confirm deletion during rollback.
var errHostLinkRetained = errors.New("host link retained after rollback failure")

// CNIError carries a spec-compliant CNI error code and version.
type CNIError struct {
	CNIVersion string
	Code       uint
	Msg        string
}

func (e *CNIError) Error() string { return e.Msg }

// CmdArgs captures standard CNI environment variables.
type CmdArgs struct {
	Command     string
	ContainerID string
	Netns       string
	IfName      string
	Args        string
	Path        string
}

// IPAMRange configures one CIDR subnet for built-in or host-local IPAM.
type IPAMRange struct {
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway,omitempty"`
}

// IPAMConfig mirrors CNI IPAM config.
type IPAMConfig struct {
	Type     string        `json:"type"`
	Subnet   string        `json:"subnet,omitempty"`
	Ranges   [][]IPAMRange `json:"ranges,omitempty"`
	DataDir  string        `json:"dataDir,omitempty"`
	StaticIP string        `json:"address,omitempty"`
}

// NetConf is the JSON network configuration passed on stdin by kubelet/containerd.
type NetConf struct {
	CNIVersion string     `json:"cniVersion"`
	Name       string     `json:"name"`
	Type       string     `json:"type"`
	Mode       string     `json:"mode,omitempty"`
	Socket     string     `json:"socket,omitempty"`
	MemifDir   string     `json:"memifDir,omitempty"`
	Zone       string     `json:"zone,omitempty"`
	VRF        string     `json:"vrf,omitempty"`
	Gateway    string     `json:"gateway,omitempty"`
	MTU        int        `json:"mtu,omitempty"`
	IPAM       IPAMConfig `json:"ipam,omitempty"`
	PrevResult *CNIResult `json:"prevResult,omitempty"`
}

// CNIInterface is one interface entry in a CNI Result.
type CNIInterface struct {
	Name    string `json:"name"`
	Mac     string `json:"mac,omitempty"`
	Sandbox string `json:"sandbox,omitempty"`
}

// CNIIPConfig is one IP assignment in a CNI Result.
// Version ("4"|"6") is populated for CNI 0.3.1 / 0.4.0 and omitted for 1.0.0.
type CNIIPConfig struct {
	Version   string `json:"version,omitempty"`
	Interface *int   `json:"interface,omitempty"`
	Address   string `json:"address"`
	Gateway   string `json:"gateway,omitempty"`
}

// CNIRoute is one route entry in a CNI Result.
type CNIRoute struct {
	Dst string `json:"dst"`
	GW  string `json:"gw,omitempty"`
}

// CNIResult is the CNI ADD JSON output.
type CNIResult struct {
	CNIVersion string         `json:"cniVersion"`
	Interfaces []CNIInterface `json:"interfaces,omitempty"`
	IPs        []CNIIPConfig  `json:"ips,omitempty"`
	Routes     []CNIRoute     `json:"routes,omitempty"`
}

// VersionResult is the CNI VERSION JSON output.
type VersionResult struct {
	CNIVersion        string   `json:"cniVersion"`
	SupportedVersions []string `json:"supportedVersions"`
}

// ErrorResult is the CNI error JSON output.
type ErrorResult struct {
	CNIVersion string `json:"cniVersion"`
	Code       uint   `json:"code"`
	Msg        string `json:"msg"`
	Details    string `json:"details,omitempty"`
}

// PodWireResult captures interface metadata returned by Backend.WirePod.
type PodWireResult struct {
	HostIfName         string
	HostMAC            string
	PodMAC             string
	MemifSock          string
	ReusedExistingLink bool
}

// Backend abstracts Linux netns/netlink/memif/IPAM/xpfd operations.
type Backend interface {
	AllocateIP(conf *NetConf, args CmdArgs) (podIP netip.Prefix, preExisting bool, err error)
	ReleaseIP(conf *NetConf, args CmdArgs) error
	WirePod(conf *NetConf, args CmdArgs, podIP netip.Prefix) (PodWireResult, error)
	CheckPod(conf *NetConf, args CmdArgs) error
	TeardownPod(conf *NetConf, args CmdArgs) error
	AttachDataplane(conf *NetConf, hostIf string, podIP netip.Prefix, wire PodWireResult) error
	DetachDataplane(conf *NetConf, hostIf string) error
}

func validateCleanAbsPath(label, p string) error {
	if p == "" {
		return fmt.Errorf("%s path is empty", label)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s path %q must be absolute", label, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%s path %q must not contain '..'", label, p)
		}
	}
	return nil
}

// LoadNetConf parses and validates CNI JSON configuration with safe defaults.
func LoadNetConf(raw []byte) (*NetConf, error) {
	var conf NetConf
	if err := json.Unmarshal(raw, &conf); err != nil {
		return nil, &CNIError{CNIVersion: "1.0.0", Code: 7, Msg: fmt.Sprintf("parse netconf: %v", err)}
	}
	if conf.CNIVersion == "" {
		conf.CNIVersion = "1.0.0"
	}
	if !versionSupported(conf.CNIVersion) {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 1, Msg: fmt.Sprintf("unsupported cniVersion %q", conf.CNIVersion)}
	}
	if conf.Mode == "" {
		conf.Mode = defaultMode
	}
	if conf.Mode == "memif" {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: "mode \"memif\" is not supported (external SOCK_SEQPACKET handshake and pod netdev plumbing not implemented, #20037)"}
	}
	if conf.Mode != "veth" {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: fmt.Sprintf("unsupported mode %q (want veth)", conf.Mode)}
	}
	if conf.Socket == "" {
		conf.Socket = defaultSocket
	}
	if err := validateCleanAbsPath("socket", conf.Socket); err != nil {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: err.Error()}
	}
	if conf.MemifDir == "" {
		conf.MemifDir = defaultMemifDir
	}
	if err := validateCleanAbsPath("memifDir", conf.MemifDir); err != nil {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: err.Error()}
	}
	if conf.IPAM.DataDir != "" {
		if err := validateCleanAbsPath("ipam.dataDir", conf.IPAM.DataDir); err != nil {
			return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: err.Error()}
		}
	}
	if conf.Gateway == "" {
		conf.Gateway = defaultGateway
	}
	if _, err := netip.ParseAddr(conf.Gateway); err != nil {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: fmt.Sprintf("invalid gateway %q: %v", conf.Gateway, err)}
	}
	if conf.MTU == 0 {
		conf.MTU = defaultMTU
	}
	if conf.MTU < 68 || conf.MTU > 65535 {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: fmt.Sprintf("invalid mtu %d", conf.MTU)}
	}
	if err := validateIPAMConfig(&conf); err != nil {
		return nil, &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: err.Error()}
	}
	return &conf, nil
}

type parsedIPAMRange struct {
	Subnet  netip.Prefix
	Gateway netip.Addr
}

// normalizePrefix unmaps IPv4-mapped IPv6 prefixes (adjusting prefix length by
// subtracting 96) so netip.PrefixFrom never yields a zero invalid prefix.
func normalizePrefix(pfx netip.Prefix) netip.Prefix {
	if !pfx.IsValid() {
		return pfx
	}
	addr := pfx.Addr()
	bits := pfx.Bits()
	if addr.Is4In6() {
		addr = addr.Unmap()
		if bits >= 96 {
			bits -= 96
		} else {
			bits = 0
		}
	}
	return netip.PrefixFrom(addr, bits)
}

func validateIPAMType(ipamType string) error {
	switch ipamType {
	case "", "host-local", "static", "xpf-ipam":
		return nil
	default:
		return fmt.Errorf("unsupported ipam.type %q (supported: host-local, static, xpf-ipam)", ipamType)
	}
}

func parseIPAMRanges(cfg IPAMConfig) ([]parsedIPAMRange, error) {
	if err := validateIPAMType(cfg.Type); err != nil {
		return nil, err
	}
	if cfg.Subnet != "" && len(cfg.Ranges) > 0 {
		return nil, errors.New("ipam cannot specify both subnet and ranges")
	}
	if len(cfg.Ranges) > 1 {
		return nil, fmt.Errorf("ipam.ranges with %d range sets is unsupported (single-IP attachment supports at most 1 range set)", len(cfg.Ranges))
	}
	if len(cfg.Ranges) == 1 {
		if len(cfg.Ranges[0]) == 0 {
			return nil, errors.New("ipam.ranges[0] must contain at least one range")
		}
		out := make([]parsedIPAMRange, 0, len(cfg.Ranges[0]))
		for i, r := range cfg.Ranges[0] {
			if r.Subnet == "" {
				return nil, fmt.Errorf("ipam.ranges[0][%d] missing subnet", i)
			}
			pfx, err := netip.ParsePrefix(r.Subnet)
			if err != nil {
				return nil, fmt.Errorf("parse ipam.ranges[0][%d].subnet %q: %w", i, r.Subnet, err)
			}
			pfx = normalizePrefix(pfx).Masked()
			var gw netip.Addr
			if r.Gateway != "" {
				gw, err = netip.ParseAddr(r.Gateway)
				if err != nil {
					return nil, fmt.Errorf("parse ipam.ranges[0][%d].gateway %q: %w", i, r.Gateway, err)
				}
				gw = gw.Unmap()
				if gw.Is6() != pfx.Addr().Is6() {
					return nil, fmt.Errorf("ipam.ranges[0][%d] subnet %s and gateway %s address family mismatch", i, pfx, gw)
				}
			}
			out = append(out, parsedIPAMRange{Subnet: pfx, Gateway: gw})
		}
		return out, nil
	}
	if cfg.Subnet == "" {
		return nil, errors.New("ipam requires subnet, ranges, or static address")
	}
	pfx, err := netip.ParsePrefix(cfg.Subnet)
	if err != nil {
		return nil, fmt.Errorf("parse ipam subnet %q: %w", cfg.Subnet, err)
	}
	pfx = normalizePrefix(pfx).Masked()
	return []parsedIPAMRange{{Subnet: pfx}}, nil
}

func validateIPAMConfig(conf *NetConf) error {
	if err := validateIPAMType(conf.IPAM.Type); err != nil {
		return err
	}
	if conf.IPAM.StaticIP != "" {
		if conf.IPAM.Subnet != "" || len(conf.IPAM.Ranges) > 0 {
			return errors.New("ipam static address cannot be combined with subnet or ranges")
		}
		pfx, err := netip.ParsePrefix(conf.IPAM.StaticIP)
		if err != nil {
			return fmt.Errorf("parse static ip %q: %w", conf.IPAM.StaticIP, err)
		}
		pfx = normalizePrefix(pfx)
		gwAddr, err := effectiveGateway(conf, pfx.Addr())
		if err != nil {
			return err
		}
		if pfx.Addr().Is6() != gwAddr.Is6() {
			return fmt.Errorf("static ip %s and gateway %s address family mismatch", pfx.Addr(), gwAddr)
		}
		if pfx.Addr() == gwAddr {
			return fmt.Errorf("static ip %s conflicts with configured gateway %s", pfx.Addr(), gwAddr)
		}
		return nil
	}
	if conf.IPAM.Subnet != "" || len(conf.IPAM.Ranges) > 0 {
		ranges, err := parseIPAMRanges(conf.IPAM)
		if err != nil {
			return err
		}
		for i, r := range ranges {
			gwAddr, err := rangeEffectiveGateway(conf, r)
			if err != nil {
				return err
			}
			if gwAddr.IsValid() && r.Subnet.Addr().Is6() != gwAddr.Is6() {
				return fmt.Errorf("ipam range %d subnet %s and effective gateway %s address family mismatch", i, r.Subnet, gwAddr)
			}
		}
		return nil
	}
	return nil
}

func rangeEffectiveGateway(conf *NetConf, r parsedIPAMRange) (netip.Addr, error) {
	if r.Gateway.IsValid() {
		return r.Gateway.Unmap(), nil
	}
	if conf.Gateway == "" {
		return netip.Addr{}, nil
	}
	gw, err := netip.ParseAddr(conf.Gateway)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid gateway %q: %w", conf.Gateway, err)
	}
	return gw.Unmap(), nil
}

func effectiveGateway(conf *NetConf, podAddr netip.Addr) (netip.Addr, error) {
	addr := podAddr.Unmap()
	if len(conf.IPAM.Ranges) == 1 {
		for _, r := range conf.IPAM.Ranges[0] {
			if r.Subnet == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(r.Subnet)
			if err != nil {
				continue
			}
			pfx = normalizePrefix(pfx).Masked()
			if pfx.Contains(addr) {
				if r.Gateway != "" {
					gw, err := netip.ParseAddr(r.Gateway)
					if err != nil {
						return netip.Addr{}, fmt.Errorf("invalid range gateway %q: %w", r.Gateway, err)
					}
					return gw.Unmap(), nil
				}
				// Stop at the first containing range to match AllocateIP order.
				break
			}
		}
	}
	gwRaw := conf.Gateway
	if gwRaw == "" {
		gwRaw = defaultGateway
	}
	gw, err := netip.ParseAddr(gwRaw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid gateway %q: %w", gwRaw, err)
	}
	return gw.Unmap(), nil
}

// HostIfName derives a collision-resistant, Linux-valid (15 chars <= IFNAMSIZ)
// host interface name from the CNI attachment tuple (network, containerID, ifName).
func HostIfName(network, containerID, ifName string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:%s\x00%d:%s\x00%d:%s", len(network), network, len(containerID), containerID, len(ifName), ifName)
	sum := h.Sum(nil)
	return "xpf" + hex.EncodeToString(sum[:6])
}

// AttachmentKey returns the unambiguous IPAM lease key for one container
// interface within a network's IPAM state file.
func AttachmentKey(containerID, ifName string) string {
	return fmt.Sprintf("%d:%s/%s", len(containerID), containerID, ifName)
}

// Dispatch executes one CNI invocation (VERSION, ADD, DEL, CHECK).
func Dispatch(args CmdArgs, stdin io.Reader, stdout io.Writer, backend Backend) error {
	cmd := strings.ToUpper(strings.TrimSpace(args.Command))
	if cmd == "VERSION" {
		return json.NewEncoder(stdout).Encode(VersionResult{
			CNIVersion:        "1.0.0",
			SupportedVersions: supportedCNIVersions,
		})
	}

	raw, err := io.ReadAll(stdin)
	if err != nil {
		return &CNIError{CNIVersion: "1.0.0", Code: 7, Msg: fmt.Sprintf("read stdin: %v", err)}
	}
	conf, err := LoadNetConf(raw)
	if err != nil {
		return err
	}

	switch cmd {
	case "ADD":
		return dispatchAdd(conf, args, stdout, backend)
	case "DEL":
		return dispatchDel(conf, args, backend)
	case "CHECK":
		return dispatchCheck(conf, args, backend)
	default:
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: fmt.Sprintf("unsupported CNI_COMMAND %q", args.Command)}
	}
}

func dispatchAdd(conf *NetConf, args CmdArgs, stdout io.Writer, backend Backend) error {
	if args.ContainerID == "" || args.IfName == "" || args.Netns == "" {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: "ADD requires CNI_CONTAINERID, CNI_NETNS, and CNI_IFNAME"}
	}
	if err := validateCleanAbsPath("CNI_NETNS", args.Netns); err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: err.Error()}
	}
	podIP, preExisting, err := backend.AllocateIP(conf, args)
	if err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: fmt.Sprintf("ipam allocate: %v", err)}
	}
	wired := false
	createdLinks := false
	attached := false
	retainIPOnRollback := preExisting
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	success := false
	defer func() {
		if success {
			return
		}
		if attached {
			_ = backend.DetachDataplane(conf, hostIf)
		}
		// #20630: Gate pod-link teardown on whether THIS invocation created
		// the links rather than on IPAM lease pre-existence. A surviving IPAM
		// lease from an earlier interrupted ADD must still be retained via
		// retainIPOnRollback, while any newly created veth pair must be torn
		// down if dataplane attach subsequently fails.
		if wired && createdLinks {
			if err := backend.TeardownPod(conf, args); err != nil {
				// Retain IPAM ownership while teardown fails so another pod
				// cannot reuse an address whose link may still be present.
				return
			}
		}
		if retainIPOnRollback {
			return
		}
		_ = backend.ReleaseIP(conf, args)
	}()

	installed := installedPodPrefix(podIP)
	gwAddr, err := effectiveGateway(conf, installed.Addr())
	if err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: err.Error()}
	}
	if installed.Addr().Is6() != gwAddr.Is6() {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: fmt.Sprintf("pod IP %s and gateway %s address family mismatch", installed.Addr(), gwAddr)}
	}
	if installed.Addr() == gwAddr {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 7, Msg: fmt.Sprintf("pod IP %s conflicts with configured gateway %s", installed.Addr(), gwAddr)}
	}

	wire, err := backend.WirePod(conf, args, podIP)
	if err != nil {
		if errors.Is(err, errHostLinkRetained) {
			retainIPOnRollback = true
		}
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: fmt.Sprintf("wire pod (%s): %v", conf.Mode, err)}
	}
	wired = true
	createdLinks = !wire.ReusedExistingLink
	if wire.HostIfName != "" {
		hostIf = wire.HostIfName
	}
	if err := backend.AttachDataplane(conf, hostIf, podIP, wire); err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: fmt.Sprintf("attach dataplane: %v", err)}
	}
	attached = true

	podIdx := 1
	ipCfg := CNIIPConfig{
		Interface: &podIdx,
		Address:   installed.String(),
		Gateway:   gwAddr.Unmap().String(),
	}
	if conf.CNIVersion == "0.3.1" || conf.CNIVersion == "0.4.0" {
		if installed.Addr().Is6() {
			ipCfg.Version = "6"
		} else {
			ipCfg.Version = "4"
		}
	}
	res := CNIResult{
		CNIVersion: conf.CNIVersion,
		Interfaces: []CNIInterface{
			{Name: hostIf, Mac: wire.HostMAC},
			{Name: args.IfName, Mac: wire.PodMAC, Sandbox: args.Netns},
		},
		IPs:    []CNIIPConfig{ipCfg},
		Routes: installedPodRoutes(installed.Addr(), gwAddr),
	}
	if err := json.NewEncoder(stdout).Encode(res); err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: fmt.Sprintf("encode CNI result: %v", err)}
	}
	success = true
	return nil
}

func dispatchDel(conf *NetConf, args CmdArgs, backend Backend) error {
	if args.ContainerID == "" || args.IfName == "" {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: "DEL requires CNI_CONTAINERID and CNI_IFNAME"}
	}
	hostIf := HostIfName(conf.Name, args.ContainerID, args.IfName)
	detachErr := backend.DetachDataplane(conf, hostIf)
	if err := backend.TeardownPod(conf, args); err != nil {
		// Retain the IPAM lease until teardown succeeds or confirms absence
		// so a subsequent ADD cannot reuse an address still in use.
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: err.Error()}
	}
	// #20041: tolerate an unavailable daemon during DEL, but surface an
	// explicit daemon-side HTTP rejection BEFORE releasing the IPAM lease so
	// the IP is retained until xpfd accepts detach (preventing IP reuse while
	// stale dataplane state remains attached).
	var rej *daemonRejectionError
	if detachErr != nil && errors.As(detachErr, &rej) {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: fmt.Sprintf("detach dataplane: %v", detachErr)}
	}
	if err := backend.ReleaseIP(conf, args); err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: err.Error()}
	}
	return nil
}

func dispatchCheck(conf *NetConf, args CmdArgs, backend Backend) error {
	if conf.CNIVersion == "0.3.1" {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: "CHECK is not supported in CNI 0.3.1"}
	}
	if args.ContainerID == "" || args.IfName == "" || args.Netns == "" {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: "CHECK requires CNI_CONTAINERID, CNI_NETNS, and CNI_IFNAME"}
	}
	if err := validateCleanAbsPath("CNI_NETNS", args.Netns); err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 4, Msg: err.Error()}
	}
	if err := backend.CheckPod(conf, args); err != nil {
		return &CNIError{CNIVersion: conf.CNIVersion, Code: 100, Msg: err.Error()}
	}
	return nil
}

func versionSupported(v string) bool {
	for _, s := range supportedCNIVersions {
		if s == v {
			return true
		}
	}
	return false
}

// installedPodPrefix returns the host-width prefix (/32 for IPv4, /128 for IPv6)
// actually installed on the pod interface by configurePodLink.
func installedPodPrefix(podIP netip.Prefix) netip.Prefix {
	addr := podIP.Addr().Unmap()
	return netip.PrefixFrom(addr, addr.BitLen())
}

// installedPodRoutes returns the exact routes installed on the pod interface:
// an on-link host route to the gateway and a default route via that gateway.
func installedPodRoutes(podAddr, gwAddr netip.Addr) []CNIRoute {
	gw := gwAddr.Unmap()
	return []CNIRoute{
		{Dst: netip.PrefixFrom(gw, gw.BitLen()).String()},
		{Dst: defaultRouteDst(podAddr.Unmap()), GW: gw.String()},
	}
}

func defaultRouteDst(ip netip.Addr) string {
	if ip.Is6() {
		return "::/0"
	}
	return "0.0.0.0/0"
}

type expectedPodState struct {
	PodIP   netip.Prefix
	Gateway netip.Addr
}

func resolveExpectedPodState(conf *NetConf, args CmdArgs, lease *netip.Prefix) (expectedPodState, error) {
	if conf.PrevResult != nil {
		return resolveExpectedStateFromPrevResult(conf, args, conf.PrevResult)
	}
	var base netip.Prefix
	if lease != nil && lease.IsValid() {
		base = *lease
	} else if conf.IPAM.StaticIP != "" {
		pfx, err := netip.ParsePrefix(conf.IPAM.StaticIP)
		if err != nil {
			return expectedPodState{}, fmt.Errorf("parse static ip %q: %w", conf.IPAM.StaticIP, err)
		}
		base = pfx
	} else {
		return expectedPodState{}, errors.New("CHECK requires prevResult or a retained IPAM lease")
	}
	installed := installedPodPrefix(base)
	gw, err := effectiveGateway(conf, installed.Addr())
	if err != nil {
		return expectedPodState{}, err
	}
	if installed.Addr().Is6() != gw.Is6() {
		return expectedPodState{}, fmt.Errorf("pod IP %s and gateway %s address family mismatch", installed.Addr(), gw)
	}
	return expectedPodState{PodIP: installed, Gateway: gw}, nil
}

func resolveExpectedStateFromPrevResult(conf *NetConf, args CmdArgs, prev *CNIResult) (expectedPodState, error) {
	if len(prev.IPs) == 0 {
		return expectedPodState{}, errors.New("prevResult has no IPs")
	}
	var matched *CNIIPConfig
	for i := range prev.IPs {
		ipCfg := &prev.IPs[i]
		if ipCfg.Interface != nil {
			idx := *ipCfg.Interface
			if idx < 0 || idx >= len(prev.Interfaces) {
				return expectedPodState{}, fmt.Errorf("prevResult IP[%d] interface index %d out of range", i, idx)
			}
			iface := prev.Interfaces[idx]
			if iface.Name != args.IfName {
				continue
			}
			if iface.Sandbox != "" && iface.Sandbox != args.Netns {
				continue
			}
			matched = ipCfg
			break
		}
	}
	if matched == nil && len(prev.IPs) == 1 && prev.IPs[0].Interface == nil {
		matched = &prev.IPs[0]
	}
	if matched == nil {
		return expectedPodState{}, fmt.Errorf("prevResult has no IP entry for interface %q", args.IfName)
	}
	pfx, err := netip.ParsePrefix(matched.Address)
	if err != nil {
		return expectedPodState{}, fmt.Errorf("parse prevResult address %q: %w", matched.Address, err)
	}
	pfx = normalizePrefix(pfx)

	var gw netip.Addr
	if matched.Gateway != "" {
		gw, err = netip.ParseAddr(matched.Gateway)
		if err != nil {
			return expectedPodState{}, fmt.Errorf("parse prevResult gateway %q: %w", matched.Gateway, err)
		}
		gw = gw.Unmap()
	} else {
		wantDef := defaultRouteDst(pfx.Addr())
		for _, r := range prev.Routes {
			if r.Dst == wantDef && r.GW != "" {
				gw, err = netip.ParseAddr(r.GW)
				if err != nil {
					return expectedPodState{}, fmt.Errorf("parse prevResult route gw %q: %w", r.GW, err)
				}
				gw = gw.Unmap()
				break
			}
		}
	}
	if !gw.IsValid() {
		gw, err = effectiveGateway(conf, pfx.Addr())
		if err != nil {
			return expectedPodState{}, err
		}
	}
	if pfx.Addr().Is6() != gw.Is6() {
		return expectedPodState{}, fmt.Errorf("prevResult IP %s and gateway %s address family mismatch", pfx.Addr(), gw)
	}
	return expectedPodState{PodIP: pfx, Gateway: gw}, nil
}

func argsFromEnv() CmdArgs {
	return CmdArgs{
		Command:     os.Getenv("CNI_COMMAND"),
		ContainerID: os.Getenv("CNI_CONTAINERID"),
		Netns:       os.Getenv("CNI_NETNS"),
		IfName:      os.Getenv("CNI_IFNAME"),
		Args:        os.Getenv("CNI_ARGS"),
		Path:        os.Getenv("CNI_PATH"),
	}
}
