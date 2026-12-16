// Package daemon implements the xpf daemon lifecycle.
//
// This file provides the native Linux SIOCETHTOOL ioctl transport, UAPI binary
// encoding/decoding, tuple parsing, and errno classification helpers for the
// hardware ntuple elephant-flow RX-ring balancer (flow_steering.go).
package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"golang.org/x/sys/unix"
)

// Linux SIOCETHTOOL UAPI constants verified against <linux/ethtool.h> and live
// ConnectX-6 mlx5_core kernels.
const (
	siocEthtoolIoctl = unix.SIOCETHTOOL // 0x8946

	ethtoolGStrings    = 0x0000001b // ETHTOOL_GSTRINGS
	ethtoolGRxClsRlCnt = 0x0000002e // ETHTOOL_GRXCLSRLCNT
	ethtoolGRxClsRule  = 0x0000002f // ETHTOOL_GRXCLSRULE
	ethtoolGRxClsRlAll = 0x00000030 // ETHTOOL_GRXCLSRLALL
	ethtoolSRxClsRlDel = 0x00000031 // ETHTOOL_SRXCLSRLDEL
	ethtoolSRxClsRlIns = 0x00000032 // ETHTOOL_SRXCLSRLINS
	ethtoolGSSetInfo   = 0x00000037 // ETHTOOL_GSSET_INFO
	ethtoolGFeatures   = 0x0000003a // ETHTOOL_GFEATURES
	ethtoolSFeatures   = 0x0000003b // ETHTOOL_SFEATURES

	ethSSFeatures = 4  // ETH_SS_FEATURES
	ethGStringLen = 32 // ETH_GSTRING_LEN

	ethtoolTCPV4Flow = 0x01 // TCP_V4_FLOW
	ethtoolUDPV4Flow = 0x02 // UDP_V4_FLOW
	ethtoolTCPV6Flow = 0x05 // TCP_V6_FLOW
	ethtoolUDPV6Flow = 0x06 // UDP_V6_FLOW

	rxClsLocSpecial = uint32(0x80000000) // RX_CLS_LOC_SPECIAL
	rxClsLocAny     = uint32(0xffffffff) // RX_CLS_LOC_ANY

	ethtoolFUnsupported = uintptr(1 << 0) // ETHTOOL_F_UNSUPPORTED
	ethtoolFWish        = uintptr(1 << 1) // ETHTOOL_F_WISH
	ethtoolFCompat      = uintptr(1 << 2) // ETHTOOL_F_COMPAT

	ntupleFeatureName = "rx-ntuple-filter"

	// Defensive allocation caps against malformed driver responses.
	ethtoolMaxFeatureStrings = 4096
	ethtoolMaxRuleCap        = 65536
	ethtoolAddSlotRetries    = 3
)

// Exact Linux UAPI struct sizes and byte offsets (explicit byte-slice encoding
// guarantees ABI immunity from Go struct-padding drift).
const (
	// struct ifreq (64-bit Linux): 40 bytes, ifr_data at offset 16.
	ethtoolIfreqSize    = 40
	ethtoolIfreqDataOff = 16

	// struct ethtool_sset_info with 1 u32 data slot: 20 bytes.
	ethtoolSSetInfoSize    = 20
	ethtoolSSetInfoCmdOff  = 0
	ethtoolSSetInfoMaskOff = 8
	ethtoolSSetInfoDataOff = 16

	// struct ethtool_gstrings header: 12 bytes + count*32.
	ethtoolGStringsHdrSize = 12
	ethtoolGStringsSetOff  = 4
	ethtoolGStringsLenOff  = 8
	ethtoolGStringsDataOff = 12

	// struct ethtool_gfeatures header: 8 bytes + blocks*16.
	ethtoolGFeaturesHdrSize   = 8
	ethtoolGFeaturesSizeOff   = 4
	ethtoolGFeaturesBlockSize = 16
	ethtoolGFeatAvailOff      = 0
	ethtoolGFeatReqOff        = 4
	ethtoolGFeatActiveOff     = 8
	ethtoolGFeatNeverChgOff   = 12

	// struct ethtool_sfeatures header: 8 bytes + blocks*8.
	ethtoolSFeaturesHdrSize   = 8
	ethtoolSFeaturesSizeOff   = 4
	ethtoolSFeaturesBlockSize = 8
	ethtoolSFeatValidOff      = 0
	ethtoolSFeatReqOff        = 4

	// struct ethtool_rxnfc: 192-byte fixed header; flexible rule_locs[] starts at 188.
	ethtoolRxNFCHdrSize     = 192
	ethtoolRxNFCFlowTypeOff = 4
	ethtoolRxNFCDataOff     = 8
	ethtoolRxNFCFSOff       = 16
	ethtoolRxNFCFSSize      = 168
	ethtoolRxNFCRuleCntOff  = 184
	ethtoolRxNFCRuleLocsOff = 188

	// struct ethtool_rx_flow_spec fields within ethtool_rxnfc (base offset 16).
	ethtoolFSFlowTypeOff   = ethtoolRxNFCFSOff + 0   // 16
	ethtoolFSHUOff         = ethtoolRxNFCFSOff + 4   // 20
	ethtoolFSMUOff         = ethtoolRxNFCFSOff + 76  // 92
	ethtoolFSRingCookieOff = ethtoolRxNFCFSOff + 152 // 168
	ethtoolFSLocationOff   = ethtoolRxNFCFSOff + 160 // 176

	// IPv4 tcpip4_spec field offsets relative to h_u (20) and m_u (92).
	ethtoolIP4SrcRelOff  = 0
	ethtoolIP4DstRelOff  = 4
	ethtoolIP4PSrcRelOff = 8
	ethtoolIP4PDstRelOff = 10
	ethtoolIP4TOSRelOff  = 12

	// IPv6 tcpip6_spec field offsets relative to h_u (20) and m_u (92).
	ethtoolIP6SrcRelOff    = 0
	ethtoolIP6DstRelOff    = 16
	ethtoolIP6PSrcRelOff   = 32
	ethtoolIP6PDstRelOff   = 34
	ethtoolIP6TClassRelOff = 36
)

// flowSteerNIC abstracts native Linux SIOCETHTOOL hardware ntuple operations
// and sysfs RX-queue enumeration so unit tests can inject a deterministic fake
// without root privileges or real NICs.
type flowSteerNIC interface {
	probeAndEnableNtuple(ctx context.Context, iface string, preEnableCheck func() bool) (flowSteerProbeStatus, error)
	addRule(ctx context.Context, iface string, tuple flowSteerTuple, queue uint32) (uint32, error)
	deleteRule(ctx context.Context, iface string, ruleID uint32) error
	readQueueCount(iface string) (int, error)
}

// flowSteerNtupleRestorer is optionally implemented by flowSteerNIC backends
// that track xpf-owned OFF->ON rx-ntuple-filter transitions and can restore
// the feature bit back to OFF on disable, release, or shutdown (#20281).
type flowSteerNtupleRestorer interface {
	ntupleEnabledByUs(iface string) bool
	disableNtuple(ctx context.Context, iface string) error
}

// flowSteerRuleReader is optionally implemented by flowSteerNIC backends that
// can inspect a live hardware ntuple slot via ETHTOOL_GRXCLSRULE to verify
// exact (tuple, queue) ownership before deleting a journaled orphan (#20059).
type flowSteerRuleReader interface {
	readRule(ctx context.Context, iface string, ruleID uint32) (flowSteerTuple, uint32, bool, error)
}

// ifreqEthtool matches Linux `struct ifreq` for SIOCETHTOOL (40 bytes on 64-bit
// Linux: 16-byte NUL-terminated ifr_name + ifr_data pointer at offset 16).
type ifreqEthtool struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [16]byte
}

// Compile-time 64-bit Linux ABI pins for struct ifreq.
var (
	_ [ethtoolIfreqSize]byte    = [unsafe.Sizeof(ifreqEthtool{})]byte{}
	_ [ethtoolIfreqDataOff]byte = [unsafe.Offsetof(ifreqEthtool{}.data)]byte{}
	_ [8]byte                   = [unsafe.Sizeof(uintptr(0))]byte{}
)

func validEthtoolIfaceName(iface string) bool {
	return len(iface) > 0 && len(iface) < unix.IFNAMSIZ && strings.IndexByte(iface, 0) < 0
}

// ioctlFlowSteerNIC is the production flowSteerNIC backed directly by Linux
// SIOCETHTOOL ioctls via golang.org/x/sys/unix (zero subprocess forks).
type ioctlFlowSteerNIC struct {
	ioctlFn      func(iface string, payload []byte) (uintptr, error)
	queueCountFn func(iface string) (int, error)
	ntupleMu     sync.Mutex
	enabledByUs  map[string]bool
}

func newIoctlFlowSteerNIC() *ioctlFlowSteerNIC {
	return &ioctlFlowSteerNIC{
		ioctlFn:      siocEthtool,
		queueCountFn: (realRSSExecutor{}).readQueueCount,
		enabledByUs:  make(map[string]bool),
	}
}

func (n *ioctlFlowSteerNIC) setNtupleEnabledByUs(iface string, owned bool) {
	n.ntupleMu.Lock()
	defer n.ntupleMu.Unlock()
	if n.enabledByUs == nil {
		n.enabledByUs = make(map[string]bool)
	}
	if owned {
		n.enabledByUs[iface] = true
	} else {
		delete(n.enabledByUs, iface)
	}
}

func (n *ioctlFlowSteerNIC) ntupleEnabledByUs(iface string) bool {
	n.ntupleMu.Lock()
	defer n.ntupleMu.Unlock()
	return n.enabledByUs[iface]
}

// disableNtuple restores rx-ntuple-filter back to OFF when xpf enabled it (#20281).
func (n *ioctlFlowSteerNIC) disableNtuple(ctx context.Context, iface string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validEthtoolIfaceName(iface) {
		n.setNtupleEnabledByUs(iface, false)
		return nil
	}
	featCount, err := n.getFeatureStringCount(ctx, iface)
	if err != nil {
		if isEthtoolPermanentUnsupportedErr(err) || isEthtoolRuleAbsentErr(err) {
			n.setNtupleEnabledByUs(iface, false)
			return nil
		}
		return err
	}
	if featCount == 0 || featCount > ethtoolMaxFeatureStrings {
		n.setNtupleEnabledByUs(iface, false)
		return nil
	}
	featIdx, found, err := n.findFeatureIndex(ctx, iface, featCount, ntupleFeatureName)
	if err != nil {
		if isEthtoolPermanentUnsupportedErr(err) || isEthtoolRuleAbsentErr(err) {
			n.setNtupleEnabledByUs(iface, false)
			return nil
		}
		return err
	}
	if !found {
		n.setNtupleEnabledByUs(iface, false)
		return nil
	}
	blocks := (featCount + 31) / 32
	_, active, _, err := n.getFeatureBit(ctx, iface, blocks, featIdx)
	if err != nil {
		if isEthtoolPermanentUnsupportedErr(err) || isEthtoolRuleAbsentErr(err) {
			n.setNtupleEnabledByUs(iface, false)
			return nil
		}
		return err
	}
	if !active {
		n.setNtupleEnabledByUs(iface, false)
		return nil
	}
	if _, err := n.setFeatureBit(ctx, iface, blocks, featIdx, false); err != nil {
		if isEthtoolPermanentUnsupportedErr(err) || isEthtoolRuleAbsentErr(err) {
			n.setNtupleEnabledByUs(iface, false)
			return nil
		}
		return err
	}
	n.setNtupleEnabledByUs(iface, false)
	return nil
}

func siocEthtool(iface string, payload []byte) (uintptr, error) {
	if !validEthtoolIfaceName(iface) || len(payload) < 4 {
		return 0, unix.EINVAL
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)

	var ifr ifreqEthtool
	copy(ifr.name[:], iface)
	ifr.data = unsafe.Pointer(&payload[0])

	r1, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(siocEthtoolIoctl), uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(payload)
	runtime.KeepAlive(&ifr)
	if errno != 0 {
		return 0, errno
	}
	return r1, nil
}

func (n *ioctlFlowSteerNIC) doIoctl(ctx context.Context, iface string, payload []byte) (uintptr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !validEthtoolIfaceName(iface) || len(payload) < 4 {
		return 0, unix.EINVAL
	}
	fn := n.ioctlFn
	if fn == nil {
		fn = siocEthtool
	}
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		r1, err := fn(iface, payload)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return r1, err
	}
}

func (n *ioctlFlowSteerNIC) readQueueCount(iface string) (int, error) {
	if n.queueCountFn != nil {
		return n.queueCountFn(iface)
	}
	return (realRSSExecutor{}).readQueueCount(iface)
}

// probeAndEnableNtuple probes ETH_SS_FEATURES -> "rx-ntuple-filter" ->
// ETHTOOL_GFEATURES -> optional ETHTOOL_SFEATURES + re-read confirmation ->
// ETHTOOL_GRXCLSRLCNT (+ GRXCLSRLALL table size check for non-special drivers).
func (n *ioctlFlowSteerNIC) probeAndEnableNtuple(
	ctx context.Context,
	iface string,
	preEnableCheck func() bool,
) (flowSteerProbeStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return flowSteerProbeTransientFail, err
	}
	if !validEthtoolIfaceName(iface) {
		return flowSteerProbeUnsupportedPermanent, unix.EINVAL
	}

	featCount, err := n.getFeatureStringCount(ctx, iface)
	if err != nil {
		if isEthtoolPermanentUnsupportedErr(err) {
			return flowSteerProbeUnsupportedPermanent, err
		}
		return flowSteerProbeTransientFail, err
	}
	if featCount == 0 || featCount > ethtoolMaxFeatureStrings {
		return flowSteerProbeUnsupportedPermanent, fmt.Errorf("unexpected ETH_SS_FEATURES count %d", featCount)
	}

	featIdx, found, err := n.findFeatureIndex(ctx, iface, featCount, ntupleFeatureName)
	if err != nil {
		if isEthtoolPermanentUnsupportedErr(err) {
			return flowSteerProbeUnsupportedPermanent, err
		}
		return flowSteerProbeTransientFail, err
	}
	if !found {
		return flowSteerProbeUnsupportedPermanent, nil
	}

	blocks := (featCount + 31) / 32
	avail, active, neverChanged, err := n.getFeatureBit(ctx, iface, blocks, featIdx)
	if err != nil {
		if isEthtoolPermanentUnsupportedErr(err) {
			return flowSteerProbeUnsupportedPermanent, err
		}
		return flowSteerProbeTransientFail, err
	}

	enabledHere := false
	rollbackEnable := func() {
		if !enabledHere {
			return
		}
		// Roll back an OFF->ON transition if confirmation getFeatureBit or any
		// later probe stage fails so rx-ntuple-filter is never stranded ON as
		// operator-owned (#20281).
		if _, rbErr := n.setFeatureBit(ctx, iface, blocks, featIdx, false); rbErr != nil {
			n.setNtupleEnabledByUs(iface, true)
		}
		enabledHere = false
	}
	if !active {
		if !avail || neverChanged {
			return flowSteerProbeUnsupportedPermanent, nil
		}
		if err := ctx.Err(); err != nil {
			return flowSteerProbeTransientFail, err
		}
		// Seat 1 TOCTOU guard: re-verify config generation + allowlist right
		// before mutating NIC offload features via ETHTOOL_SFEATURES.
		if preEnableCheck != nil && !preEnableCheck() {
			return flowSteerProbeTransientFail, context.Canceled
		}
		r1, err := n.setFeatureBit(ctx, iface, blocks, featIdx, true)
		if err != nil {
			if isEthtoolPermanentUnsupportedErr(err) {
				return flowSteerProbeUnsupportedPermanent, err
			}
			return flowSteerProbeTransientFail, err
		}
		if r1&ethtoolFUnsupported != 0 {
			return flowSteerProbeUnsupportedPermanent, unix.EOPNOTSUPP
		}
		enabledHere = true
		_, nowActive, _, err := n.getFeatureBit(ctx, iface, blocks, featIdx)
		if err != nil {
			rollbackEnable()
			if isEthtoolPermanentUnsupportedErr(err) {
				return flowSteerProbeUnsupportedPermanent, err
			}
			return flowSteerProbeTransientFail, err
		}
		if !nowActive {
			enabledHere = false
			return flowSteerProbeUnsupportedPermanent, nil
		}
	}

	special, ruleCnt, err := n.getRxRuleCount(ctx, iface)
	if err != nil {
		rollbackEnable()
		if isEthtoolPermanentUnsupportedErr(err) {
			return flowSteerProbeUnsupportedPermanent, err
		}
		return flowSteerProbeTransientFail, err
	}
	if !special {
		tableSize, _, err := n.getRxRuleAll(ctx, iface, ruleCnt)
		if err != nil {
			rollbackEnable()
			if isEthtoolPermanentUnsupportedErr(err) {
				return flowSteerProbeUnsupportedPermanent, err
			}
			return flowSteerProbeTransientFail, err
		}
		if tableSize == 0 {
			rollbackEnable()
			return flowSteerProbeUnsupportedPermanent, unix.EOPNOTSUPP
		}
	}

	if enabledHere {
		n.setNtupleEnabledByUs(iface, true)
	}
	return flowSteerProbeSupported, nil
}

// addRule installs one exact 5-tuple RX class rule targeting `queue`,
// implementing rmgr-compatible slot allocation:
//   - Drivers setting RX_CLS_LOC_SPECIAL insert with RX_CLS_LOC_ANY and return
//     the kernel-assigned location.
//   - Fixed-table drivers (e.g. mlx5_core with table_size=1024) enumerate
//     occupied locations via GRXCLSRLALL, scan top-down from tableSize-1 to 0,
//     and retry up to 3x on concurrent EEXIST/EBUSY slot collisions.
func (n *ioctlFlowSteerNIC) addRule(
	ctx context.Context,
	iface string,
	tuple flowSteerTuple,
	queue uint32,
) (uint32, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if !validEthtoolIfaceName(iface) {
		return 0, unix.EINVAL
	}
	// Validate and pre-encode the tuple before issuing any ioctls.
	if _, err := encodeRxNFCInsert(tuple, queue, 0); err != nil {
		return 0, err
	}

	special, ruleCnt, err := n.getRxRuleCount(ctx, iface)
	if err != nil {
		return 0, err
	}

	if special {
		buf, err := encodeRxNFCInsert(tuple, queue, rxClsLocAny)
		if err != nil {
			return 0, err
		}
		if _, err := n.doIoctl(ctx, iface, buf); err != nil {
			return 0, err
		}
		gotLoc := binary.NativeEndian.Uint32(buf[ethtoolFSLocationOff : ethtoolFSLocationOff+4])
		if gotLoc&rxClsLocSpecial != 0 {
			return 0, fmt.Errorf("ethtool SRXCLSRLINS returned unresolved special location 0x%x", gotLoc)
		}
		return gotLoc, nil
	}

	var lastErr error
	for attempt := 0; attempt < ethtoolAddSlotRetries; attempt++ {
		if attempt > 0 {
			_, ruleCnt, err = n.getRxRuleCount(ctx, iface)
			if err != nil {
				return 0, err
			}
		}
		tableSize, locs, err := n.getRxRuleAll(ctx, iface, ruleCnt)
		if err != nil {
			return 0, err
		}
		if tableSize == 0 {
			return 0, unix.EOPNOTSUPP
		}
		loc, ok := findFreeRxRuleLocation(tableSize, locs)
		if !ok {
			return 0, unix.ENOSPC
		}
		buf, err := encodeRxNFCInsert(tuple, queue, loc)
		if err != nil {
			return 0, err
		}
		_, err = n.doIoctl(ctx, iface, buf)
		if err == nil {
			return binary.NativeEndian.Uint32(buf[ethtoolFSLocationOff : ethtoolFSLocationOff+4]), nil
		}
		if errors.Is(err, unix.EEXIST) || errors.Is(err, unix.EBUSY) {
			lastErr = err
			continue
		}
		return 0, err
	}
	return 0, lastErr
}

// deleteRule removes a single RX class rule by location ID via ETHTOOL_SRXCLSRLDEL.
func (n *ioctlFlowSteerNIC) deleteRule(ctx context.Context, iface string, ruleID uint32) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validEthtoolIfaceName(iface) {
		return unix.EINVAL
	}
	buf := encodeRxNFCDelete(ruleID)
	_, err := n.doIoctl(ctx, iface, buf)
	return err
}

// readRule inspects one RX class rule slot via ETHTOOL_GRXCLSRULE (#20059).
// Returns (tuple, queue, true, nil) when the slot holds an exact 5-tuple rule
// matching xpf's mask layout, (zero, 0, false, nil) when absent or a different
// rule shape (such as an operator wildcard/FLOW_EXT rule), or an error on I/O
// failure.
func (n *ioctlFlowSteerNIC) readRule(ctx context.Context, iface string, ruleID uint32) (flowSteerTuple, uint32, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return flowSteerTuple{}, 0, false, err
	}
	if !validEthtoolIfaceName(iface) {
		return flowSteerTuple{}, 0, false, unix.EINVAL
	}
	buf := make([]byte, ethtoolRxNFCHdrSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolGRxClsRule)
	binary.NativeEndian.PutUint32(buf[ethtoolFSLocationOff:ethtoolFSLocationOff+4], ruleID)
	if _, err := n.doIoctl(ctx, iface, buf); err != nil {
		if isEthtoolRuleAbsentErr(err) {
			return flowSteerTuple{}, 0, false, nil
		}
		return flowSteerTuple{}, 0, false, err
	}
	tup, queue, ok := decodeRxNFCRule(buf)
	return tup, queue, ok, nil
}

func decodeRxNFCRule(buf []byte) (flowSteerTuple, uint32, bool) {
	if len(buf) < ethtoolRxNFCHdrSize {
		return flowSteerTuple{}, 0, false
	}
	ringCookie := binary.NativeEndian.Uint64(buf[ethtoolFSRingCookieOff : ethtoolFSRingCookieOff+8])
	if ringCookie > uint64(^uint32(0)) {
		return flowSteerTuple{}, 0, false
	}
	rawFT := binary.NativeEndian.Uint32(buf[ethtoolFSFlowTypeOff : ethtoolFSFlowTypeOff+4])
	switch rawFT {
	case ethtoolTCPV4Flow, ethtoolUDPV4Flow:
		// Verify exact 5-tuple masks (all 0xff on IPs/ports, 0x00 on TOS).
		for i := 0; i < 4; i++ {
			if buf[ethtoolFSMUOff+ethtoolIP4SrcRelOff+i] != 0xff || buf[ethtoolFSMUOff+ethtoolIP4DstRelOff+i] != 0xff {
				return flowSteerTuple{}, 0, false
			}
		}
		if buf[ethtoolFSMUOff+ethtoolIP4PSrcRelOff] != 0xff || buf[ethtoolFSMUOff+ethtoolIP4PSrcRelOff+1] != 0xff ||
			buf[ethtoolFSMUOff+ethtoolIP4PDstRelOff] != 0xff || buf[ethtoolFSMUOff+ethtoolIP4PDstRelOff+1] != 0xff ||
			buf[ethtoolFSMUOff+ethtoolIP4TOSRelOff] != 0x00 {
			return flowSteerTuple{}, 0, false
		}
		var src4, dst4 [4]byte
		copy(src4[:], buf[ethtoolFSHUOff+ethtoolIP4SrcRelOff:ethtoolFSHUOff+ethtoolIP4SrcRelOff+4])
		copy(dst4[:], buf[ethtoolFSHUOff+ethtoolIP4DstRelOff:ethtoolFSHUOff+ethtoolIP4DstRelOff+4])
		ft := "tcp4"
		if rawFT == ethtoolUDPV4Flow {
			ft = "udp4"
		}
		return flowSteerTuple{
			flowType: ft,
			srcIP:    netip.AddrFrom4(src4).String(),
			dstIP:    netip.AddrFrom4(dst4).String(),
			srcPort:  binary.BigEndian.Uint16(buf[ethtoolFSHUOff+ethtoolIP4PSrcRelOff : ethtoolFSHUOff+ethtoolIP4PSrcRelOff+2]),
			dstPort:  binary.BigEndian.Uint16(buf[ethtoolFSHUOff+ethtoolIP4PDstRelOff : ethtoolFSHUOff+ethtoolIP4PDstRelOff+2]),
		}, uint32(ringCookie), true

	case ethtoolTCPV6Flow, ethtoolUDPV6Flow:
		for i := 0; i < 16; i++ {
			if buf[ethtoolFSMUOff+ethtoolIP6SrcRelOff+i] != 0xff || buf[ethtoolFSMUOff+ethtoolIP6DstRelOff+i] != 0xff {
				return flowSteerTuple{}, 0, false
			}
		}
		if buf[ethtoolFSMUOff+ethtoolIP6PSrcRelOff] != 0xff || buf[ethtoolFSMUOff+ethtoolIP6PSrcRelOff+1] != 0xff ||
			buf[ethtoolFSMUOff+ethtoolIP6PDstRelOff] != 0xff || buf[ethtoolFSMUOff+ethtoolIP6PDstRelOff+1] != 0xff ||
			buf[ethtoolFSMUOff+ethtoolIP6TClassRelOff] != 0x00 {
			return flowSteerTuple{}, 0, false
		}
		var src6, dst6 [16]byte
		copy(src6[:], buf[ethtoolFSHUOff+ethtoolIP6SrcRelOff:ethtoolFSHUOff+ethtoolIP6SrcRelOff+16])
		copy(dst6[:], buf[ethtoolFSHUOff+ethtoolIP6DstRelOff:ethtoolFSHUOff+ethtoolIP6DstRelOff+16])
		ft := "tcp6"
		if rawFT == ethtoolUDPV6Flow {
			ft = "udp6"
		}
		return flowSteerTuple{
			flowType: ft,
			srcIP:    netip.AddrFrom16(src6).String(),
			dstIP:    netip.AddrFrom16(dst6).String(),
			srcPort:  binary.BigEndian.Uint16(buf[ethtoolFSHUOff+ethtoolIP6PSrcRelOff : ethtoolFSHUOff+ethtoolIP6PSrcRelOff+2]),
			dstPort:  binary.BigEndian.Uint16(buf[ethtoolFSHUOff+ethtoolIP6PDstRelOff : ethtoolFSHUOff+ethtoolIP6PDstRelOff+2]),
		}, uint32(ringCookie), true

	default:
		return flowSteerTuple{}, 0, false
	}
}

func (n *ioctlFlowSteerNIC) getFeatureStringCount(ctx context.Context, iface string) (uint32, error) {
	buf := make([]byte, ethtoolSSetInfoSize)
	binary.NativeEndian.PutUint32(buf[ethtoolSSetInfoCmdOff:ethtoolSSetInfoCmdOff+4], ethtoolGSSetInfo)
	binary.NativeEndian.PutUint64(buf[ethtoolSSetInfoMaskOff:ethtoolSSetInfoMaskOff+8], uint64(1)<<ethSSFeatures)
	if _, err := n.doIoctl(ctx, iface, buf); err != nil {
		return 0, err
	}
	mask := binary.NativeEndian.Uint64(buf[ethtoolSSetInfoMaskOff : ethtoolSSetInfoMaskOff+8])
	if mask&(uint64(1)<<ethSSFeatures) == 0 {
		return 0, unix.EOPNOTSUPP
	}
	return binary.NativeEndian.Uint32(buf[ethtoolSSetInfoDataOff : ethtoolSSetInfoDataOff+4]), nil
}

func (n *ioctlFlowSteerNIC) findFeatureIndex(
	ctx context.Context,
	iface string,
	featCount uint32,
	target string,
) (uint32, bool, error) {
	buf := make([]byte, ethtoolGStringsHdrSize+int(featCount)*ethGStringLen)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolGStrings)
	binary.NativeEndian.PutUint32(buf[ethtoolGStringsSetOff:ethtoolGStringsSetOff+4], ethSSFeatures)
	binary.NativeEndian.PutUint32(buf[ethtoolGStringsLenOff:ethtoolGStringsLenOff+4], featCount)
	if _, err := n.doIoctl(ctx, iface, buf); err != nil {
		return 0, false, err
	}
	gotLen := binary.NativeEndian.Uint32(buf[ethtoolGStringsLenOff : ethtoolGStringsLenOff+4])
	if gotLen > featCount {
		gotLen = featCount
	}
	for i := uint32(0); i < gotLen; i++ {
		off := ethtoolGStringsDataOff + int(i)*ethGStringLen
		raw := buf[off : off+ethGStringLen]
		if nul := bytes.IndexByte(raw, 0); nul >= 0 {
			raw = raw[:nul]
		}
		if string(raw) == target {
			return i, true, nil
		}
	}
	return 0, false, nil
}

func (n *ioctlFlowSteerNIC) getFeatureBit(
	ctx context.Context,
	iface string,
	blocks uint32,
	featIdx uint32,
) (avail, active, neverChanged bool, err error) {
	buf := make([]byte, ethtoolGFeaturesHdrSize+int(blocks)*ethtoolGFeaturesBlockSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolGFeatures)
	binary.NativeEndian.PutUint32(buf[ethtoolGFeaturesSizeOff:ethtoolGFeaturesSizeOff+4], blocks)
	if _, err := n.doIoctl(ctx, iface, buf); err != nil {
		return false, false, false, err
	}
	gotBlocks := binary.NativeEndian.Uint32(buf[ethtoolGFeaturesSizeOff : ethtoolGFeaturesSizeOff+4])
	b := featIdx / 32
	if b >= gotBlocks || b >= blocks {
		return false, false, false, unix.EOPNOTSUPP
	}
	mask := uint32(1) << (featIdx % 32)
	base := ethtoolGFeaturesHdrSize + int(b)*ethtoolGFeaturesBlockSize
	avail = binary.NativeEndian.Uint32(buf[base+ethtoolGFeatAvailOff:base+ethtoolGFeatAvailOff+4])&mask != 0
	active = binary.NativeEndian.Uint32(buf[base+ethtoolGFeatActiveOff:base+ethtoolGFeatActiveOff+4])&mask != 0
	neverChanged = binary.NativeEndian.Uint32(buf[base+ethtoolGFeatNeverChgOff:base+ethtoolGFeatNeverChgOff+4])&mask != 0
	return avail, active, neverChanged, nil
}

func (n *ioctlFlowSteerNIC) enableFeatureBit(
	ctx context.Context,
	iface string,
	blocks uint32,
	featIdx uint32,
) (uintptr, error) {
	return n.setFeatureBit(ctx, iface, blocks, featIdx, true)
}

func (n *ioctlFlowSteerNIC) setFeatureBit(
	ctx context.Context,
	iface string,
	blocks uint32,
	featIdx uint32,
	enable bool,
) (uintptr, error) {
	b := featIdx / 32
	if b >= blocks {
		return 0, unix.EINVAL
	}
	buf := make([]byte, ethtoolSFeaturesHdrSize+int(blocks)*ethtoolSFeaturesBlockSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolSFeatures)
	binary.NativeEndian.PutUint32(buf[ethtoolSFeaturesSizeOff:ethtoolSFeaturesSizeOff+4], blocks)
	mask := uint32(1) << (featIdx % 32)
	base := ethtoolSFeaturesHdrSize + int(b)*ethtoolSFeaturesBlockSize
	binary.NativeEndian.PutUint32(buf[base+ethtoolSFeatValidOff:base+ethtoolSFeatValidOff+4], mask)
	req := uint32(0)
	if enable {
		req = mask
	}
	binary.NativeEndian.PutUint32(buf[base+ethtoolSFeatReqOff:base+ethtoolSFeatReqOff+4], req)
	return n.doIoctl(ctx, iface, buf)
}

func (n *ioctlFlowSteerNIC) getRxRuleCount(ctx context.Context, iface string) (special bool, ruleCnt uint32, err error) {
	buf := make([]byte, ethtoolRxNFCHdrSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolGRxClsRlCnt)
	if _, err := n.doIoctl(ctx, iface, buf); err != nil {
		return false, 0, err
	}
	data := binary.NativeEndian.Uint64(buf[ethtoolRxNFCDataOff : ethtoolRxNFCDataOff+8])
	special = (data & uint64(rxClsLocSpecial)) != 0
	ruleCnt = binary.NativeEndian.Uint32(buf[ethtoolRxNFCRuleCntOff : ethtoolRxNFCRuleCntOff+4])
	return special, ruleCnt, nil
}

func (n *ioctlFlowSteerNIC) getRxRuleAll(
	ctx context.Context,
	iface string,
	hintCnt uint32,
) (uint64, []uint32, error) {
	capSlots := uint64(hintCnt)
	if capSlots > ethtoolMaxRuleCap {
		return 0, nil, unix.EMSGSIZE
	}

	const maxAttempts = 2
	for attempt := 0; attempt < maxAttempts; attempt++ {
		// Pass the exact rule_cnt from ETHTOOL_GRXCLSRLCNT (matching upstream
		// ethtool): ConnectX-6 mlx5_core returns -EINVAL when rule_cnt exceeds
		// the currently installed rule count (e.g. rule_cnt=16 with 0 rules).
		buf := make([]byte, ethtoolRxNFCHdrSize+int(capSlots)*4)
		binary.NativeEndian.PutUint32(buf[0:4], ethtoolGRxClsRlAll)
		binary.NativeEndian.PutUint32(buf[ethtoolRxNFCRuleCntOff:ethtoolRxNFCRuleCntOff+4], uint32(capSlots))
		_, err := n.doIoctl(ctx, iface, buf)
		if err != nil {
			if attempt+1 < maxAttempts && (errors.Is(err, unix.EMSGSIZE) || (errors.Is(err, unix.EINVAL) && capSlots > 0)) {
				_, freshCnt, cntErr := n.getRxRuleCount(ctx, iface)
				if cntErr != nil {
					return 0, nil, cntErr
				}
				if uint64(freshCnt) > ethtoolMaxRuleCap {
					return 0, nil, unix.EMSGSIZE
				}
				if errors.Is(err, unix.EINVAL) && uint64(freshCnt) == capSlots {
					// Rule count did not change; EINVAL is a genuine driver error.
					return 0, nil, err
				}
				capSlots = uint64(freshCnt)
				continue
			}
			return 0, nil, err
		}
		data := binary.NativeEndian.Uint64(buf[ethtoolRxNFCDataOff : ethtoolRxNFCDataOff+8])
		tableSize := data & ^uint64(rxClsLocSpecial)
		outCnt := uint64(binary.NativeEndian.Uint32(buf[ethtoolRxNFCRuleCntOff : ethtoolRxNFCRuleCntOff+4]))
		if outCnt > ethtoolMaxRuleCap {
			// Fail closed: never return a truncated occupied-slot list that
			// could cause SRXCLSRLINS to overwrite an existing rule.
			return 0, nil, unix.EMSGSIZE
		}
		if outCnt > capSlots {
			if attempt+1 < maxAttempts {
				capSlots = outCnt
				continue
			}
			// Fail closed after retry exhaustion.
			return 0, nil, unix.EMSGSIZE
		}
		locs := make([]uint32, outCnt)
		for i := uint64(0); i < outCnt; i++ {
			off := ethtoolRxNFCRuleLocsOff + int(i)*4
			locs[i] = binary.NativeEndian.Uint32(buf[off : off+4])
		}
		return tableSize, locs, nil
	}
	return 0, nil, unix.EMSGSIZE
}

func findFreeRxRuleLocation(tableSize uint64, occupied []uint32) (uint32, bool) {
	if tableSize == 0 {
		return 0, false
	}
	maxSlots := tableSize
	// Clamp below RX_CLS_LOC_SPECIAL (bit 31) so candidate slots never collide
	// with special kernel location flags.
	if maxSlots > uint64(rxClsLocSpecial) {
		maxSlots = uint64(rxClsLocSpecial)
	}
	used := make(map[uint32]struct{}, len(occupied))
	for _, loc := range occupied {
		used[loc] = struct{}{}
	}
	for loc := int64(maxSlots) - 1; loc >= 0; loc-- {
		cand := uint32(loc)
		if _, busy := used[cand]; !busy {
			return cand, true
		}
	}
	return 0, false
}

// encodeRxNFCInsert builds a 192-byte ETHTOOL_SRXCLSRLINS payload with exact
// 5-tuple match values (big-endian IPs & ports) and kernel UAPI masks (1=match
// bit, 0=wildcard; tos/tclass=0x00 wildcard).
func encodeRxNFCInsert(tuple flowSteerTuple, queue uint32, location uint32) ([]byte, error) {
	if tuple.srcPort == 0 || tuple.dstPort == 0 {
		return nil, unix.EINVAL
	}
	src, err := netip.ParseAddr(strings.TrimSpace(tuple.srcIP))
	if err != nil || !src.IsValid() || src.IsUnspecified() || src.Zone() != "" || src.Is4In6() {
		return nil, unix.EINVAL
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(tuple.dstIP))
	if err != nil || !dst.IsValid() || dst.IsUnspecified() || dst.Zone() != "" || dst.Is4In6() {
		return nil, unix.EINVAL
	}

	buf := make([]byte, ethtoolRxNFCHdrSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolSRxClsRlIns)

	switch tuple.flowType {
	case "tcp4", "udp4":
		if !src.Is4() || !dst.Is4() {
			return nil, unix.EINVAL
		}
		ft := uint32(ethtoolTCPV4Flow)
		if tuple.flowType == "udp4" {
			ft = ethtoolUDPV4Flow
		}
		binary.NativeEndian.PutUint32(buf[ethtoolFSFlowTypeOff:ethtoolFSFlowTypeOff+4], ft)

		src4 := src.As4()
		dst4 := dst.As4()
		copy(buf[ethtoolFSHUOff+ethtoolIP4SrcRelOff:ethtoolFSHUOff+ethtoolIP4SrcRelOff+4], src4[:])
		copy(buf[ethtoolFSHUOff+ethtoolIP4DstRelOff:ethtoolFSHUOff+ethtoolIP4DstRelOff+4], dst4[:])
		binary.BigEndian.PutUint16(buf[ethtoolFSHUOff+ethtoolIP4PSrcRelOff:ethtoolFSHUOff+ethtoolIP4PSrcRelOff+2], tuple.srcPort)
		binary.BigEndian.PutUint16(buf[ethtoolFSHUOff+ethtoolIP4PDstRelOff:ethtoolFSHUOff+ethtoolIP4PDstRelOff+2], tuple.dstPort)
		buf[ethtoolFSHUOff+ethtoolIP4TOSRelOff] = 0

		// Kernel UAPI masks: 1 = match bit, 0 = wildcard (tos wildcarded).
		for i := 0; i < 4; i++ {
			buf[ethtoolFSMUOff+ethtoolIP4SrcRelOff+i] = 0xff
			buf[ethtoolFSMUOff+ethtoolIP4DstRelOff+i] = 0xff
		}
		buf[ethtoolFSMUOff+ethtoolIP4PSrcRelOff] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP4PSrcRelOff+1] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP4PDstRelOff] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP4PDstRelOff+1] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP4TOSRelOff] = 0x00

	case "tcp6", "udp6":
		if !src.Is6() || !dst.Is6() {
			return nil, unix.EINVAL
		}
		ft := uint32(ethtoolTCPV6Flow)
		if tuple.flowType == "udp6" {
			ft = ethtoolUDPV6Flow
		}
		binary.NativeEndian.PutUint32(buf[ethtoolFSFlowTypeOff:ethtoolFSFlowTypeOff+4], ft)

		src6 := src.As16()
		dst6 := dst.As16()
		copy(buf[ethtoolFSHUOff+ethtoolIP6SrcRelOff:ethtoolFSHUOff+ethtoolIP6SrcRelOff+16], src6[:])
		copy(buf[ethtoolFSHUOff+ethtoolIP6DstRelOff:ethtoolFSHUOff+ethtoolIP6DstRelOff+16], dst6[:])
		binary.BigEndian.PutUint16(buf[ethtoolFSHUOff+ethtoolIP6PSrcRelOff:ethtoolFSHUOff+ethtoolIP6PSrcRelOff+2], tuple.srcPort)
		binary.BigEndian.PutUint16(buf[ethtoolFSHUOff+ethtoolIP6PDstRelOff:ethtoolFSHUOff+ethtoolIP6PDstRelOff+2], tuple.dstPort)
		buf[ethtoolFSHUOff+ethtoolIP6TClassRelOff] = 0

		// Kernel UAPI masks: 1 = match bit, 0 = wildcard (tclass wildcarded).
		for i := 0; i < 16; i++ {
			buf[ethtoolFSMUOff+ethtoolIP6SrcRelOff+i] = 0xff
			buf[ethtoolFSMUOff+ethtoolIP6DstRelOff+i] = 0xff
		}
		buf[ethtoolFSMUOff+ethtoolIP6PSrcRelOff] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP6PSrcRelOff+1] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP6PDstRelOff] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP6PDstRelOff+1] = 0xff
		buf[ethtoolFSMUOff+ethtoolIP6TClassRelOff] = 0x00

	default:
		return nil, unix.EINVAL
	}

	binary.NativeEndian.PutUint64(buf[ethtoolFSRingCookieOff:ethtoolFSRingCookieOff+8], uint64(queue))
	binary.NativeEndian.PutUint32(buf[ethtoolFSLocationOff:ethtoolFSLocationOff+4], location)
	return buf, nil
}

func encodeRxNFCDelete(ruleID uint32) []byte {
	buf := make([]byte, ethtoolRxNFCHdrSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolSRxClsRlDel)
	binary.NativeEndian.PutUint32(buf[ethtoolFSLocationOff:ethtoolFSLocationOff+4], ruleID)
	return buf
}

// flowSteerTuple is a validated, canonical pre-NAT ingress 5-tuple suitable
// for a hardware SIOCETHTOOL ntuple rule.
type flowSteerTuple struct {
	flowType string // "tcp4", "udp4", "tcp6", "udp6"
	srcIP    string
	dstIP    string
	srcPort  uint16
	dstPort  uint16
}

func flowSteerTupleLess(a, b flowSteerTuple) bool {
	if a.flowType != b.flowType {
		return a.flowType < b.flowType
	}
	if a.srcIP != b.srcIP {
		return a.srcIP < b.srcIP
	}
	if a.dstIP != b.dstIP {
		return a.dstIP < b.dstIP
	}
	if a.srcPort != b.srcPort {
		return a.srcPort < b.srcPort
	}
	return a.dstPort < b.dstPort
}

func resolveSteeringInterface(rawIface string, allowedSet map[string]bool) (string, bool) {
	rawIface = strings.TrimSpace(rawIface)
	if rawIface == "" {
		return "", false
	}
	if allowedSet[rawIface] {
		return rawIface, true
	}
	if dot := strings.IndexByte(rawIface, '.'); dot > 0 {
		parent := rawIface[:dot]
		if allowedSet[parent] {
			return parent, true
		}
	}
	return "", false
}

func parseFlowSteerTuple(t dpuserspace.FlowTupleStatus) (flowSteerTuple, bool) {
	if t.SrcPort == 0 || t.DstPort == 0 {
		return flowSteerTuple{}, false
	}
	src, err := netip.ParseAddr(strings.TrimSpace(t.SrcIP))
	if err != nil || !src.IsValid() || src.IsUnspecified() || src.Zone() != "" || src.Is4In6() {
		return flowSteerTuple{}, false
	}
	dst, err := netip.ParseAddr(strings.TrimSpace(t.DstIP))
	if err != nil || !dst.IsValid() || dst.IsUnspecified() || dst.Zone() != "" || dst.Is4In6() {
		return flowSteerTuple{}, false
	}
	if src.Is4() != dst.Is4() {
		return flowSteerTuple{}, false
	}

	isV4 := src.Is4()
	if t.AddrFamily != 0 {
		switch t.AddrFamily {
		case unix.AF_INET:
			if !isV4 {
				return flowSteerTuple{}, false
			}
		case unix.AF_INET6:
			if isV4 {
				return flowSteerTuple{}, false
			}
		default:
			return flowSteerTuple{}, false
		}
	}

	var flowType string
	switch t.Protocol {
	case unix.IPPROTO_TCP:
		if isV4 {
			flowType = "tcp4"
		} else {
			flowType = "tcp6"
		}
	case unix.IPPROTO_UDP:
		if isV4 {
			flowType = "udp4"
		} else {
			flowType = "udp6"
		}
	default:
		return flowSteerTuple{}, false
	}

	return flowSteerTuple{
		flowType: flowType,
		srcIP:    src.String(),
		dstIP:    dst.String(),
		srcPort:  t.SrcPort,
		dstPort:  t.DstPort,
	}, true
}

// isEthtoolPermanentUnsupportedErr classifies kernel errnos indicating the
// NIC/driver genuinely cannot support hardware ntuple steering (distinct from
// transient EBUSY / EAGAIN / ENODEV / timeout errors that retry with backoff).
func isEthtoolPermanentUnsupportedErr(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.ENOSYS)
}

// isEthtoolRuleAbsentErr reports whether an ETHTOOL_SRXCLSRLDEL failure means
// the rule or netdev is already gone (ENOENT / ENODEV), so ownership can be
// dropped immediately rather than retrying deletion.
func isEthtoolRuleAbsentErr(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV)
}

// isEthtoolNoSpaceErr reports hardware TCAM / flow-table exhaustion (ENOSPC).
func isEthtoolNoSpaceErr(err error) bool {
	return errors.Is(err, unix.ENOSPC)
}
