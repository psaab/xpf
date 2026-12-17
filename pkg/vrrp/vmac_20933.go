package vrrp

import (
	"log/slog"
	"net"
	"sync/atomic"
	"time"
)

// vrrpParityState20933 holds multi-interface tracking and RFC 9568/v2 parity
// runtime fields embedded in vrrpInstance (#20933).
type vrrpParityState20933 struct {
	trackDownByIface      map[string]bool // guarded by mu
	irbAllMembersDown     bool            // #20934: true when all IRB bridge members are down; guarded by mu
	autoNoPseudoHeader    bool            // guarded by mu
	autoNoPseudoHeaderSet bool            // guarded by mu
	versionMismatches     atomic.Uint64
}

// #20933: RFC 3768 / RFC 5798 / RFC 9568 virtual MACs, VRRPv2 timing/version
// helpers, IPv4 v3 TX checksum modes, and multi-interface tracking primitives.

const (
	// vrrpVersion2 is RFC 3768 (IPv4-only, 8-byte trailing auth field).
	vrrpVersion2 = 2
	// vrrpV2AuthLen is the fixed 8-byte authentication data trailer in VRRPv2
	// advertisements (RFC 3768 §5.3.9; zero-filled for AuthType=0).
	vrrpV2AuthLen = 8

	ChecksumModeRFC9568      = "rfc9568"
	ChecksumModePseudoHeader = "pseudo-header"
	ChecksumModeAuto         = "auto"
)

// TrackEntry describes one interface tracked by a VRRP instance (#20933).
// When WithdrawOnDown is true (`decrement 0`), the tracked interface going down
// withdraws this virtual router (effective priority 0 -> step down / stay BACKUP)
// instead of applying a partial PriorityCost deduction.
type TrackEntry struct {
	Interface      string
	PriorityCost   int
	WithdrawOnDown bool
}

// VirtualMAC returns the RFC 3768 / RFC 5798 / RFC 9568 virtual router MAC:
//   - IPv4: 00:00:5e:00:01:<vrid>
//   - IPv6: 00:00:5e:00:02:<vrid>
func VirtualMAC(isIPv6 bool, vrid uint8) net.HardwareAddr {
	fam := byte(0x01)
	if isIPv6 {
		fam = 0x02
	}
	return net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, fam, vrid}
}

// IsVirtualMAC reports whether mac is an RFC VRRP virtual router MAC, and
// returns its address family and VRID.
func IsVirtualMAC(mac net.HardwareAddr) (isIPv6 bool, vrid uint8, ok bool) {
	if len(mac) != 6 || mac[0] != 0x00 || mac[1] != 0x00 || mac[2] != 0x5e || mac[3] != 0x00 ||
		(mac[4] != 0x01 && mac[4] != 0x02) {
		return false, 0, false
	}
	return mac[4] == 0x02, mac[5], true
}

// VirtualLinkLocal returns the RFC 9568 §5.2.9 link-local IPv6 address derived
// from the IPv6 VRRP virtual router MAC `00:00:5e:00:02:<vrid>`:
// fe80::0200:5eff:fe00:02<vrid>.
func VirtualLinkLocal(vrid uint8) net.IP {
	return net.IP{
		0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02, vrid,
	}
}

// effectiveVRRPVersion returns 2 for VRRPv2 or 3 for VRRPv3 (default).
func effectiveVRRPVersion(v int) uint8 {
	if v == vrrpVersion2 {
		return vrrpVersion2
	}
	return vrrpVersion
}

// skewTimeForVersion returns Skew_Time for VRRP version 2 or 3:
//   - VRRPv2 (RFC 3768 §6.1): ((256 - Priority) / 256) * 1s (fixed 1s unit)
//   - VRRPv3 (RFC 5798/9568 §6.1): ((256 - Priority) / 256) * Master_Adver_Interval
func skewTimeForVersion(version uint8, advert time.Duration, effPrio int) time.Duration {
	if version == vrrpVersion2 {
		return time.Duration(256-effPrio) * time.Second / 256
	}
	return skewFor(advert, effPrio)
}

// masterDownForVersion returns Master_Down_Interval for VRRP version 2 or 3.
func masterDownForVersion(version uint8, advert time.Duration, effPrio int) time.Duration {
	return 3*advert + skewTimeForVersion(version, advert, effPrio)
}

// effectivePriorityMulti computes the effective priority across all tracked
// interfaces (#20933). Priority 0 (resign) and 255 (address owner) pass
// through unchanged. If any down tracked interface has WithdrawOnDown=true
// (`decrement 0`), returns (0, true, true). Otherwise sums PriorityCost for
// all down tracked interfaces and clamps to [1, 254].
func effectivePriorityMulti(configured int, tracks []TrackEntry, downByIface map[string]bool) (effective int, trackDown bool, withdrawn bool) {
	if configured == 0 || configured == addressOwnerPriority {
		return configured, false, false
	}
	totalCost := 0
	for _, tr := range tracks {
		if tr.Interface == "" || !downByIface[tr.Interface] {
			continue
		}
		trackDown = true
		if tr.WithdrawOnDown {
			return 0, true, true
		}
		totalCost += tr.PriorityCost
	}
	if !trackDown {
		return configured, false, false
	}
	eff := configured - totalCost
	if eff < 1 {
		eff = 1
	} else if eff > 254 {
		eff = 254
	}
	return eff, true, false
}

// trackEntriesEqual compares two TrackEntry slices for config-update diffing.
func trackEntriesEqual(a, b []TrackEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// effectiveTrackEntries returns the canonical slice of tracked interfaces for
// cfg: cfg.TrackInterfaces when populated, otherwise a 1-element slice built
// from legacy TrackInterface / TrackPriorityCost.
func effectiveTrackEntries(cfg Instance) []TrackEntry {
	if len(cfg.TrackInterfaces) > 0 {
		out := make([]TrackEntry, len(cfg.TrackInterfaces))
		copy(out, cfg.TrackInterfaces)
		return out
	}
	if cfg.TrackInterface != "" {
		return []TrackEntry{{
			Interface:    cfg.TrackInterface,
			PriorityCost: cfg.TrackPriorityCost,
		}}
	}
	return nil
}

// txNoPseudoHeaderLocked returns whether an IPv4 VRRPv3 advertisement should
// omit the IPv4 pseudo-header (RFC 9568) rather than include it (RFC 5798).
// Caller holds vi.mu.
func (vi *vrrpInstance) txNoPseudoHeaderLocked() bool {
	if effectiveVRRPVersion(vi.cfg.Version) == vrrpVersion2 {
		return true
	}
	switch vi.cfg.ChecksumMode {
	case ChecksumModeRFC9568:
		return true
	case ChecksumModeAuto:
		if vi.autoNoPseudoHeaderSet {
			return vi.autoNoPseudoHeader
		}
		// Auto starts in RFC 9568 form and adapts to peers on RX.
		return true
	default:
		// "" or ChecksumModePseudoHeader: preserve default RFC 5798 behavior.
		return false
	}
}

// acceptPacketVersionAndChecksum enforces protocol version match (v2 vs v3)
// and updates auto-adapt IPv4 VRRPv3 checksum state when ChecksumModeAuto is
// active (#20933). Returns false when pkt must be discarded.
func (vi *vrrpInstance) acceptPacketVersionAndChecksum(pkt *VRRPPacket) bool {
	if pkt == nil {
		return false
	}
	vi.mu.Lock()
	wantVer := effectiveVRRPVersion(vi.cfg.Version)
	if pkt.Version != 0 && pkt.Version != wantVer {
		vi.mu.Unlock()
		vi.versionMismatches.Add(1)
		return false
	}
	if wantVer == vrrpVersion && vi.cfg.ChecksumMode == ChecksumModeAuto &&
		pkt.SrcIP != nil && pkt.SrcIP.To4() != nil {
		if pkt.SawPseudoHeader && !pkt.SawNoPseudoHeader {
			vi.autoNoPseudoHeader = false
			vi.autoNoPseudoHeaderSet = true
		} else if pkt.SawNoPseudoHeader && !pkt.SawPseudoHeader {
			vi.autoNoPseudoHeader = true
			vi.autoNoPseudoHeaderSet = true
		}
	}
	vi.mu.Unlock()
	return true
}

// isTrackWithdrawn reports whether any down tracked interface with
// WithdrawOnDown (`decrement 0`) currently withdraws this instance (#20933),
// or whether an IRB gateway has zero operationally up bridge members (#20934).
func (vi *vrrpInstance) isTrackWithdrawn() bool {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	if vi.cfg.IsIRB && vi.irbAllMembersDown {
		return true
	}
	if len(vi.cfg.TrackInterfaces) == 0 {
		return false
	}
	_, _, withdrawn := effectivePriorityMulti(vi.cfg.Priority, vi.cfg.TrackInterfaces, vi.trackDownByIface)
	return withdrawn
}

// virtualMACForFamily returns the RFC virtual MAC for standalone VRRP GARP/NA
// announcements when UseVirtualMAC is enabled and this is not a RETH instance
// (#20933). Returns nil for RETH instances (which use the RETH virtual MAC).
func (vi *vrrpInstance) virtualMACForFamily(isIPv6 bool) net.HardwareAddr {
	vi.mu.RLock()
	useVMAC := vi.cfg.UseVirtualMAC && vi.cfg.Family != ""
	vrid := uint8(vi.cfg.GroupID)
	vi.mu.RUnlock()
	if !useVMAC || vrid == 0 {
		return nil
	}
	return VirtualMAC(isIPv6, vrid)
}

// applyParityConfigLocked copies #20933 scalar/multi-track config fields into
// vi.cfg under vi.mu.
func (vi *vrrpInstance) applyParityConfigLocked(cfg Instance) {
	vi.cfg.AcceptData = cfg.AcceptData
	vi.cfg.AcceptDataSet = cfg.AcceptDataSet
	vi.cfg.Version = cfg.Version
	vi.cfg.ChecksumMode = cfg.ChecksumMode
	vi.cfg.UseVirtualMAC = cfg.UseVirtualMAC
	if vi.cfg.TrackInterface != cfg.TrackInterface || !trackEntriesEqual(vi.cfg.TrackInterfaces, cfg.TrackInterfaces) {
		vi.trackGen++
	}
	vi.cfg.TrackInterface = cfg.TrackInterface
	vi.cfg.TrackPriorityCost = cfg.TrackPriorityCost
	if len(cfg.TrackInterfaces) > 0 {
		vi.cfg.TrackInterfaces = make([]TrackEntry, len(cfg.TrackInterfaces))
		copy(vi.cfg.TrackInterfaces, cfg.TrackInterfaces)
	} else {
		vi.cfg.TrackInterfaces = nil
	}
}

// stepDownIfTrackWithdrawn resigns immediately if a decrement-0 tracked link
// is down while MASTER (#20933).
func (vi *vrrpInstance) stepDownIfTrackWithdrawn(masterDownTimer, advertTimer *time.Timer) bool {
	if !vi.isTrackWithdrawn() {
		return false
	}
	slog.Info("vrrp: withdraw-tracked interface down while MASTER; stepping down", "key", vi.key())
	vi.sendAdvert(0)
	vi.becomeBackup(masterDownTimer, advertTimer)
	return true
}

func (m *Manager) seedInstanceTracks20933(vi *vrrpInstance, inst *Instance) {
	if len(inst.TrackInterfaces) > 0 {
		m.seedTrackStateMulti(vi, inst.TrackInterfaces)
	} else if inst.TrackInterface != "" {
		m.seedTrackState(vi, inst.TrackInterface)
	}
	if inst.IsIRB && len(inst.BridgeMembers) > 0 {
		vi.syncIRBMemberLinkState(m.linkState)
	}
}
