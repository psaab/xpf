package daemon

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/nfqueue"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ipsecCaptureDivertSpec converts one complete four-class queue generation into
// the nftables ruleset shape. The caller must provide all four provenance
// classes for every tunnel; an incomplete generation is refused rather than
// installing a partial inet/bridge or forward/input diversion. An empty
// generation is itself a closed quarantine request.
func ipsecCaptureDivertSpec(handles []ipsecQueueHandle) (xnft.IpsecDivertSpec, error) {
	var spec xnft.IpsecDivertSpec
	if len(handles) == 0 {
		spec.QuarantineAll = true
		spec.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonUnknown
		return spec, nil
	}
	unknown := func() (xnft.IpsecDivertSpec, error) {
		return xnft.IpsecDivertSpec{
			QuarantineAll:       true,
			QuarantineRawReason: xnft.IpsecQuarantineReason(0xff),
		}, nil
	}
	seen := make(map[uint16]struct{}, len(handles))
	for _, handle := range handles {
		if handle.Number == 0 || handle.Epoch == 0 || handle.Key.Owner == "" || handle.Key.STN == "" || handle.Key.Ifindex <= 0 {
			return unknown()
		}
		if _, exists := seen[handle.Number]; exists {
			return unknown()
		}
		seen[handle.Number] = struct{}{}
		ifname, ifID := config.XFRMIfNameAndID(handle.Key.STN)
		if ifID == 0 || ifname == "" {
			return xnft.IpsecDivertSpec{
				QuarantineAll:           true,
				QuarantineReasonMask:    xnft.IpsecQuarantineMaskIFIDUnderivable,
				QuarantinePrimaryReason: xnft.IpsecQuarantineReasonIFIDUnderivable,
			}, nil
		}
		rule := xnft.IpsecDivertRule{Ifname: ifname, Master: handle.Key.Master, Queue: handle.Number}
		switch handle.Key.Family {
		case ipsecFamilyInet:
			switch handle.Key.Hook {
			case ipsecHookForward:
				spec.InetForward = append(spec.InetForward, rule)
			case ipsecHookInput:
				spec.InetInput = append(spec.InetInput, rule)
			default:
				return unknown()
			}
		case ipsecFamilyBridge:
			switch handle.Key.Hook {
			case ipsecHookForward:
				spec.BridgeForward = append(spec.BridgeForward, rule)
			case ipsecHookInput:
				spec.BridgeInput = append(spec.BridgeInput, rule)
			default:
				return unknown()
			}
		default:
			return unknown()
		}
	}
	if len(spec.InetForward) == 0 || len(spec.InetInput) == 0 || len(spec.BridgeForward) == 0 || len(spec.BridgeInput) == 0 {
		return spec, fmt.Errorf("ipsec capture: incomplete four-class queue generation")
	}
	return spec, nil
}

func ipsecCaptureDivertSpecWithQuarantine(handles []ipsecQueueHandle, quarantine xnft.IpsecDivertSpec) (xnft.IpsecDivertSpec, error) {
	// #15066: CandidateIfindices alone is not a quarantine request. A valid
	// tunnel stages its ifindex as a candidate so a later quarantine reason
	// can deny it; only an explicit reason (QuarantineAll, a reason mask, or
	// a primary/raw reason) may close admission. finalize clears candidates
	// when no reason exists, and this predicate must agree.
	if quarantine.QuarantineAll || quarantine.QuarantineReasonMask != 0 ||
		quarantine.QuarantinePrimaryReason != xnft.IpsecQuarantineReasonUnknown ||
		quarantine.QuarantineRawReason != xnft.IpsecQuarantineReasonUnknown ||
		quarantine.QuarantineRawMask != 0 {
		quarantine.QuarantineAll = true
		return quarantine, nil
	}
	quarantine.CandidateIfindices = nil
	return ipsecCaptureDivertSpec(handles)
}

// for one generation. A fresh registry is required on every rotation so a
// recycled queue number cannot reinterpret an old held packet as the new
// tunnel/hook/family owner.
func ipsecCaptureRegisterOrigins(registry *nfqueue.OriginRegistry, handles []ipsecQueueHandle) error {
	if registry == nil {
		return fmt.Errorf("ipsec capture: nil origin registry")
	}
	for _, handle := range handles {
		if handle.Number == 0 || handle.Key.Ifindex <= 0 || handle.Key.Owner == "" || handle.Key.STN == "" {
			return fmt.Errorf("ipsec capture: invalid origin handle %+v", handle)
		}
		if handle.Key.MasterIfindex < 0 || (handle.Key.Master == "") != (handle.Key.MasterIfindex == 0) {
			return fmt.Errorf("ipsec capture: inconsistent VRF master provenance %+v", handle)
		}
		family := nfqueue.CaptureFamilyInet
		if handle.Key.Family == ipsecFamilyBridge {
			family = nfqueue.CaptureFamilyBridge
		} else if handle.Key.Family != ipsecFamilyInet {
			return fmt.Errorf("ipsec capture: unknown origin family %d", handle.Key.Family)
		}
		hook := nfqueue.CaptureHookForward
		if handle.Key.Hook == ipsecHookInput {
			hook = nfqueue.CaptureHookInput
		} else if handle.Key.Hook != ipsecHookForward {
			return fmt.Errorf("ipsec capture: unknown origin hook %d", handle.Key.Hook)
		}
		if err := registry.Register(handle.Number, nfqueue.CaptureOrigin{
			Family:        family,
			Hook:          hook,
			Owner:         handle.Key.Owner,
			STN:           handle.Key.STN,
			OwnedIfindex:  uint32(handle.Key.Ifindex),
			MasterIfindex: uint32(handle.Key.MasterIfindex),
		}); err != nil {
			return err
		}
	}
	return nil
}

// ipsecCaptureQueueEpochSnapshot returns deterministic wire order for a
// generation. Queue number is not sufficient authority identity; each row
// carries the allocator epoch that Rust checks before q0 admission.
func ipsecCaptureQueueEpochSnapshot(handles []ipsecQueueHandle) []dpuserspace.QueueEpochSnapshot {
	rows := make([]dpuserspace.QueueEpochSnapshot, 0, len(handles))
	for _, handle := range handles {
		if handle.Number == 0 || handle.Epoch == 0 {
			continue
		}
		rows = append(rows, dpuserspace.QueueEpochSnapshot{Queue: handle.Number, Epoch: handle.Epoch})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Queue < rows[j].Queue })
	return rows
}

type pmechTunnelZone struct {
	ifID          uint32
	ifindex       uint32
	masterIfindex uint32
	zoneID        uint32
	reason        nfqueue.ZoneReason
}

// pmechZoneSnapshot freezes the live-ifindex map per capture generation.
// Rotations publish a new value and mark the old one stale before any old
// descriptor can be interpreted by a new generation. Accepted config/FIB and
// P-MECH identities advance together at successful snapshot boundaries.
type pmechAcceptedAuthority struct {
	configGeneration       uint64
	fibGeneration          uint32
	inventoryGeneration    uint64
	inventoryFIBGeneration uint32
	policyIdentity         [32]byte
}

type pmechZoneSnapshot struct {
	generation    uint64
	fibGeneration uint32
	accepted      atomic.Pointer[pmechAcceptedAuthority]
	current       atomic.Bool
	tunnels       map[string]pmechTunnelZone
	queueEpochs   map[uint16]uint64
}

func (s *pmechZoneSnapshot) ResolveSTN(stn string) nfqueue.ZoneResolution {
	if s == nil {
		return nfqueue.ZoneResolution{Reason: nfqueue.ZoneReasonEvaluatorUnavailable}
	}
	if !s.Current() {
		return nfqueue.ZoneResolution{Reason: nfqueue.ZoneReasonStaleGeneration}
	}
	tunnel, ok := s.tunnels[stn]
	if !ok {
		return nfqueue.ZoneResolution{Reason: nfqueue.ZoneReasonUnknownGeneration}
	}
	return nfqueue.ZoneResolution{ZoneID: tunnel.zoneID, IfID: tunnel.ifID, Reason: tunnel.reason}
}

func (s *pmechZoneSnapshot) Generations() (uint64, uint32) {
	if s == nil {
		return 0, 0
	}
	return s.generation, s.fibGeneration
}

func (s *pmechZoneSnapshot) AcceptedGenerations() (uint64, uint32) {
	authority := s.loadAcceptedAuthority()
	return authority.configGeneration, authority.fibGeneration
}

func (s *pmechZoneSnapshot) PacketAuthority() nfqueue.ZoneSnapshotPacketAuthority {
	authority := s.loadAcceptedAuthority()
	return nfqueue.ZoneSnapshotPacketAuthority{
		ConfigGeneration:            authority.configGeneration,
		FIBGeneration:               authority.fibGeneration,
		PMechInventoryGeneration:    authority.inventoryGeneration,
		PMechInventoryFIBGeneration: authority.inventoryFIBGeneration,
		PMechPolicyIdentity:         authority.policyIdentity,
	}
}

func (s *pmechZoneSnapshot) loadAcceptedAuthority() pmechAcceptedAuthority {
	if s == nil {
		return pmechAcceptedAuthority{}
	}
	if authority := s.accepted.Load(); authority != nil {
		return *authority
	}
	return pmechAcceptedAuthority{}
}

func (s *pmechZoneSnapshot) QueueEpoch(queue uint16) uint64 {
	if s == nil {
		return 0
	}
	return s.queueEpochs[queue]
}

func (s *pmechZoneSnapshot) Current() bool {
	return s != nil && s.current.Load()
}

func (s *pmechZoneSnapshot) ValidateOrigin(origin nfqueue.CaptureOrigin) nfqueue.ZoneReason {
	if s == nil || !s.Current() {
		return nfqueue.ZoneReasonStaleGeneration
	}
	tunnel, ok := s.tunnels[origin.STN]
	if !ok || tunnel.ifID == 0 {
		return nfqueue.ZoneReasonUnknownGeneration
	}
	if tunnel.ifindex == 0 || tunnel.ifindex != origin.OwnedIfindex ||
		tunnel.masterIfindex != origin.MasterIfindex {
		return nfqueue.ZoneReasonStaleGeneration
	}
	if tunnel.reason != nfqueue.ZoneReasonZoned {
		return tunnel.reason
	}
	return nfqueue.ZoneReasonZoned
}

// buildPMechZoneSnapshot performs the D1 ownership-aware if_id join. It
// intentionally takes already-staged handles: no packet-path netlink lookup
// is possible, and the resulting live-ifindex table is immutable.
func buildPMechZoneSnapshot(cfg *config.Config, handles []ipsecQueueHandle, generation uint64, fibGeneration uint32) *pmechZoneSnapshot {
	snapshot := &pmechZoneSnapshot{
		generation: generation, fibGeneration: fibGeneration,
		tunnels:     make(map[string]pmechTunnelZone),
		queueEpochs: make(map[uint16]uint64),
	}
	snapshot.current.Store(true)
	snapshot.accepted.Store(&pmechAcceptedAuthority{
		configGeneration: generation,
		fibGeneration:    fibGeneration,
	})
	if cfg == nil {
		return snapshot
	}
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	quarantined := config.ZoneQuarantineExclusionsForConfig(cfg)
	seenBind := make(map[uint32]map[string]struct{})
	vpnNames := make([]string, 0, len(cfg.Security.IPsec.VPNs))
	for name := range cfg.Security.IPsec.VPNs {
		vpnNames = append(vpnNames, name)
	}
	sort.Strings(vpnNames)
	for _, vpnName := range vpnNames {
		vpn := cfg.Security.IPsec.VPNs[vpnName]
		if vpn == nil || vpn.BindInterface == "" {
			continue
		}
		_, ifID := config.XFRMIfNameAndID(vpn.BindInterface)
		if ifID == 0 {
			continue
		}
		binds := seenBind[ifID]
		if binds == nil {
			binds = make(map[string]struct{})
			seenBind[ifID] = binds
		}
		binds[vpnName] = struct{}{}
		owned := uint32(0)
		claimSeen := false
		ambiguous := false
		for _, zoneName := range zoneNames {
			zone := cfg.Security.Zones[zoneName]
			if zone == nil {
				continue
			}
			for _, ref := range zone.Interfaces {
				_, refID := config.XFRMIfNameAndID(ref)
				if refID != ifID || !config.BindInterfaceOwnsRef(vpn.BindInterface, ref) {
					continue
				}
				claimSeen = true
				if _, blocked := quarantined[zoneName]; blocked {
					ambiguous = true
					continue
				}
				zoneID := config.StableZoneID(zoneName)
				if owned != 0 && owned != zoneID {
					ambiguous = true
					continue
				}
				owned = zoneID
			}
		}
		reason := nfqueue.ZoneReasonUnzoned
		zoneID := owned
		if ambiguous {
			zoneID = 0
			reason = nfqueue.ZoneReasonAmbiguous
		} else if claimSeen && owned != 0 {
			reason = nfqueue.ZoneReasonZoned
		}
		if prior, ok := snapshot.tunnels[vpn.BindInterface]; ok && prior.ifID == ifID {
			reason = nfqueue.ZoneReasonAmbiguous
			zoneID = 0
		}
		snapshot.tunnels[vpn.BindInterface] = pmechTunnelZone{ifID: ifID, zoneID: zoneID, reason: reason}
	}
	for _, handle := range handles {
		snapshot.queueEpochs[handle.Number] = handle.Epoch
		tunnel, ok := snapshot.tunnels[handle.Key.STN]
		if !ok {
			continue
		}
		if tunnel.ifindex != 0 && (tunnel.ifindex != uint32(handle.Key.Ifindex) ||
			tunnel.masterIfindex != uint32(handle.Key.MasterIfindex)) {
			tunnel.reason = nfqueue.ZoneReasonStaleGeneration
			tunnel.zoneID = 0
		}
		tunnel.ifindex = uint32(handle.Key.Ifindex)
		tunnel.masterIfindex = uint32(handle.Key.MasterIfindex)
		snapshot.tunnels[handle.Key.STN] = tunnel
	}
	for ifID, binds := range seenBind {
		if len(binds) < 2 {
			continue
		}
		for stn, tunnel := range snapshot.tunnels {
			if tunnel.ifID == ifID {
				tunnel.reason = nfqueue.ZoneReasonAmbiguous
				tunnel.zoneID = 0
				snapshot.tunnels[stn] = tunnel
			}
		}
	}
	return snapshot
}

func samePMechTunnelZones(a, b *pmechZoneSnapshot) bool {
	if a == nil || b == nil || len(a.tunnels) != len(b.tunnels) {
		return false
	}
	for stn, want := range b.tunnels {
		if got, ok := a.tunnels[stn]; !ok || got != want {
			return false
		}
	}
	return true
}

type ipsecReinjectSubmitter interface {
	nfqueue.ReinjectSubmitter
	AnnounceReinject(runID string, generation, permitEpoch uint64, permitOpen bool, epochs []nfqueue.ReinjectQueueEpoch) error
	Close() error
}

type d11AuthorityOverride struct {
	runID       string
	generation  uint64
	permitEpoch uint64
	permitOpen  bool
	rows        []nfqueue.ReinjectQueueEpoch
}

type ipsecCaptureRuntime struct {
	supervisor          *ipsecSupervisor
	handles             []ipsecQueueHandle
	queues              []IpsecCaptureQueue
	registry            *nfqueue.OriginRegistry
	actor               *IpsecCapturePipeline
	submitter           ipsecReinjectSubmitter
	spec                xnft.IpsecDivertSpec
	runID               string
	stageGeneration     uint64
	zoneSnapshot        *pmechZoneSnapshot
	authorityMu         sync.Mutex
	d11Override         *d11AuthorityOverride
	d11Armer            *nfqueue.D11AttestationArmer
	d11Ledger           *nfqueue.D11AttestationLedger
	d11RunID            string
	d11Invalidate       func(string)
	announced           bool
	announcedRunID      string
	announcedGeneration uint64
	announcedPermit     uint64
	announcedOpen       bool
	announcedRows       []nfqueue.ReinjectQueueEpoch
}

func (r *ipsecCaptureRuntime) sameKeys(keys []ipsecQueueKey) bool {
	if r == nil || len(r.handles) != len(keys) {
		return false
	}
	for i := range keys {
		current := r.handles[i].Key
		current.Generation = 0
		next := keys[i]
		next.Generation = 0
		if current != next {
			return false
		}
	}
	return true
}

func (r *ipsecCaptureRuntime) epochSnapshot() (uint64, []dpuserspace.QueueEpochSnapshot) {
	if r == nil || r.supervisor == nil {
		return 0, nil
	}
	permit := r.supervisor.loadPermit()
	if permit == nil || permit.state != ipsecPermitOpen {
		return 0, nil
	}
	return permit.permitEpoch, ipsecCaptureQueueEpochSnapshot(r.handles)
}

// tunnelRowsSnapshot returns one immutable identity row per admitted STN.
// Rows come only from the staged queue handles and their ownership-checked
// zone snapshot: a config VPN that never received admitted queues is not
// published. Any incomplete or conflicting join is omitted so Rust binds an
// empty/partial authority set and denies closed-world rather than guessing.
func (r *ipsecCaptureRuntime) tunnelRowsSnapshot() []dpuserspace.IpsecTunnelRowSnapshot {
	if r == nil || r.zoneSnapshot == nil || !r.zoneSnapshot.Current() || len(r.handles) == 0 {
		return nil
	}
	rowsBySTN := make(map[string]dpuserspace.IpsecTunnelRowSnapshot, len(r.handles))
	invalid := make(map[string]struct{})
	for _, handle := range r.handles {
		stn := handle.Key.STN
		// #19391: Rust's IpsecTunnelRows / PMechInventory / xpf-usp1 re-entry
		// path is strictly main-table-only (domain 0 / table 254). Omit
		// VRF-enslaved tunnels from main-table tunnel rows so Rust also fails
		// closed if any frame were ever submitted for a VRF tunnel.
		if handle.Key.Master != "" || handle.Key.MasterIfindex != 0 {
			continue
		}
		if stn == "" || handle.Key.Ifindex <= 0 || int64(handle.Key.Ifindex) > int64(1<<31-1) {
			if stn != "" {
				invalid[stn] = struct{}{}
			}
			continue
		}
		tunnel, ok := r.zoneSnapshot.tunnels[stn]
		if !ok || tunnel.reason != nfqueue.ZoneReasonZoned ||
			tunnel.ifID == 0 || tunnel.ifindex == 0 ||
			tunnel.ifindex != uint32(handle.Key.Ifindex) {
			invalid[stn] = struct{}{}
			continue
		}
		row := dpuserspace.IpsecTunnelRowSnapshot{
			STN:            stn,
			IfID:           tunnel.ifID,
			LogicalIfindex: int32(tunnel.ifindex),
		}
		if previous, exists := rowsBySTN[stn]; exists && previous != row {
			invalid[stn] = struct{}{}
			continue
		}
		rowsBySTN[stn] = row
	}
	for stn := range invalid {
		delete(rowsBySTN, stn)
	}
	stns := make([]string, 0, len(rowsBySTN))
	for stn := range rowsBySTN {
		stns = append(stns, stn)
	}
	sort.Strings(stns)
	rows := make([]dpuserspace.IpsecTunnelRowSnapshot, 0, len(stns))
	for _, stn := range stns {
		rows = append(rows, rowsBySTN[stn])
	}
	return rows
}

// configSnapshotAuthority is the single daemon-side feed used by the
// userspace snapshot compiler. It preserves the permit-gated S5 epoch feed
// while publishing the staged P-MECH identity rows even when the permit is
// temporarily closed; the D11 submit-admission gate and nftables remain
// fail-closed until it opens.
func (r *ipsecCaptureRuntime) configSnapshotAuthority() (
	uint64,
	[]dpuserspace.QueueEpochSnapshot,
	uint64,
	[]dpuserspace.IpsecTunnelRowSnapshot,
) {
	permitEpoch, queueEpochs := r.epochSnapshot()
	return permitEpoch, queueEpochs, r.generation(), r.tunnelRowsSnapshot()
}

// publishSnapshotAuthority updates the shared config/FIB half of packet
// advisories only after the corresponding ConfigSnapshot has been accepted.
// The capture-generation half remains immutable per admitted handle.
func (r *ipsecCaptureRuntime) publishSnapshotAuthority(
	configGeneration uint64,
	fibGeneration uint32,
	snapshot *dpuserspace.ConfigSnapshot,
) {
	if r == nil {
		return
	}
	if r.zoneSnapshot != nil {
		authority := r.zoneSnapshot.loadAcceptedAuthority()
		authority.configGeneration = configGeneration
		authority.fibGeneration = fibGeneration
		if snapshot != nil {
			authority.inventoryGeneration = 0
			authority.inventoryFIBGeneration = 0
			authority.policyIdentity = [32]byte{}
			if snapshot.PMechInventory != nil {
				authority.inventoryGeneration = snapshot.PMechInventory.Generation
				authority.inventoryFIBGeneration = snapshot.PMechInventory.FIBGeneration
				if digest, err := hex.DecodeString(snapshot.PMechInventory.PolicyIdentity); err == nil &&
					len(digest) == len(authority.policyIdentity) {
					copy(authority.policyIdentity[:], digest)
				}
			}
		}
		r.zoneSnapshot.accepted.Store(&authority)
	}
	if r.actor != nil {
		r.actor.publishSnapshotAuthority(configGeneration, fibGeneration)
	}
}

// ipsecCaptureConfigSnapshot selects the generation that an in-flight
// snapshot apply is about to commit. Staged queues must win while pending so
// the helper's rows and nftables authority describe the same admitted set;
// a failed apply never reaches publishIpsecCaptureCommitted and therefore
// leaves the previous runtime selected on the next snapshot.
func (d *Daemon) ipsecCaptureConfigSnapshot(configGeneration uint64, fibGeneration uint32) (
	uint64,
	[]dpuserspace.QueueEpochSnapshot,
	uint64,
	[]dpuserspace.IpsecTunnelRowSnapshot,
) {
	if d == nil {
		return 0, nil, 0, nil
	}
	d.ipsecCaptureMu.Lock()
	pending := d.ipsecCaptureStagePending
	stageGeneration := d.ipsecCaptureStageGeneration
	capture := d.ipsecCapture
	if pending {
		capture = d.ipsecCaptureStaged
	}
	d.ipsecCaptureMu.Unlock()
	if capture == nil {
		if pending {
			return 0, nil, stageGeneration, nil
		}
		return 0, nil, 0, nil
	}
	permitEpoch, queueEpochs, captureGeneration, rows := capture.configSnapshotAuthority()
	if pending {
		captureGeneration = stageGeneration
	}
	return permitEpoch, queueEpochs, captureGeneration, rows
}

// publishIpsecCaptureSnapshotAuthority commits the config/FIB half only after
// the helper has ACKed the matching snapshot. Selecting staged first mirrors
// ipsecCaptureConfigSnapshot and makes a same-key apply safe without mutating
// receive goroutines' copied queue descriptors.
func (d *Daemon) publishIpsecCaptureSnapshotAuthority(
	configGeneration uint64,
	fibGeneration uint32,
	captureGeneration uint64,
) {
	d.publishIpsecCaptureSnapshotAuthorityState(configGeneration, fibGeneration, captureGeneration, nil)
}

func (d *Daemon) publishIpsecCaptureSnapshotAuthorityForSnapshot(
	configGeneration uint64,
	snapshot *dpuserspace.ConfigSnapshot,
) {
	if snapshot == nil {
		return
	}
	d.publishIpsecCaptureSnapshotAuthorityState(
		configGeneration,
		snapshot.FIBGeneration,
		snapshot.IpsecTunnelSnapshotGeneration,
		snapshot,
	)
}

func (d *Daemon) publishIpsecCaptureSnapshotAuthorityState(
	configGeneration uint64,
	fibGeneration uint32,
	captureGeneration uint64,
	snapshot *dpuserspace.ConfigSnapshot,
) {
	if d == nil {
		return
	}
	d.ipsecCaptureMu.Lock()
	defer d.ipsecCaptureMu.Unlock()
	pending := d.ipsecCaptureStagePending
	capture := d.ipsecCapture
	if pending {
		capture = d.ipsecCaptureStaged
		if captureGeneration != d.ipsecCaptureStageGeneration {
			return
		}
	} else if capture == nil {
		if captureGeneration != 0 {
			return
		}
	} else if capture.generation() != captureGeneration {
		return
	}
	if capture != nil {
		capture.publishSnapshotAuthority(configGeneration, fibGeneration, snapshot)
	}
	if pending {
		// This callback is invoked only from Manager's applied-snapshot
		// success boundary. The daemon must retain a staged runtime even when
		// ApplyConfig later reports a post-publish status error. Recording the
		// stage token under this same mutex prevents an old callback from
		// marking a replacement stage as landed.
		d.ipsecCaptureSnapshotLandedGeneration = d.ipsecCaptureStageGeneration
	}
}

func (d *Daemon) ipsecCaptureSnapshotLandedForStage() bool {
	if d == nil {
		return false
	}
	d.ipsecCaptureMu.Lock()
	defer d.ipsecCaptureMu.Unlock()
	return d.ipsecCaptureStagePending &&
		d.ipsecCaptureSnapshotLandedGeneration == d.ipsecCaptureStageGeneration
}

func (r *ipsecCaptureRuntime) authoritySnapshot() (string, uint64, uint64, bool, []nfqueue.ReinjectQueueEpoch) {
	if r == nil {
		return "", 0, 0, false, nil
	}
	r.authorityMu.Lock()
	defer r.authorityMu.Unlock()
	return r.authoritySnapshotLocked()
}

func (r *ipsecCaptureRuntime) authoritySnapshotLocked() (string, uint64, uint64, bool, []nfqueue.ReinjectQueueEpoch) {
	if r == nil {
		return "", 0, 0, false, nil
	}
	runID, generation, permitEpoch, permitOpen, rows := r.normalAuthoritySnapshotLocked()
	if override := r.d11Override; override != nil {
		if !override.permitOpen {
			// A D11 close must revoke exactly the selected join key even if
			// the shared supervisor still reports OPEN for a newer owner.
			return override.runID, override.generation, override.permitEpoch, false,
				append([]nfqueue.ReinjectQueueEpoch(nil), override.rows...)
		}
		if permitOpen && permitEpoch == override.permitEpoch &&
			generation == override.generation && sameReinjectQueueEpochs(rows, override.rows) {
			return override.runID, override.generation, override.permitEpoch, true,
				append([]nfqueue.ReinjectQueueEpoch(nil), override.rows...)
		}
		// A revoke, queue rotation, or generation change invalidates the
		// attestation override. Never re-announce stale OPEN authority.
		r.d11Override = nil
		if r.d11Invalidate != nil {
			r.d11Invalidate("D11 authority drift")
		}
	}
	return runID, generation, permitEpoch, permitOpen, rows
}

func (r *ipsecCaptureRuntime) normalAuthoritySnapshotLocked() (string, uint64, uint64, bool, []nfqueue.ReinjectQueueEpoch) {
	if r == nil {
		return "", 0, 0, false, nil
	}
	if r.supervisor == nil {
		return r.runID, r.generation(), 0, false, nil
	}
	permit := r.supervisor.loadPermit()
	if permit == nil {
		return r.runID, r.generation(), 0, false, nil
	}
	runID := r.runID
	generation := r.generation()
	if r.actor != nil {
		status := r.actor.Status()
		if status.RunID != "" {
			runID = status.RunID
		}
		if status.Generation != 0 {
			generation = status.Generation
		}
	}
	rows := ipsecCaptureQueueEpochSnapshot(r.handles)
	wireRows := make([]nfqueue.ReinjectQueueEpoch, 0, len(rows))
	for _, row := range rows {
		wireRows = append(wireRows, nfqueue.ReinjectQueueEpoch{Queue: row.Queue, Epoch: row.Epoch})
	}
	return runID, generation, permit.permitEpoch, permit.state == ipsecPermitOpen, wireRows
}

func (r *ipsecCaptureRuntime) generation() uint64 {
	if r == nil || len(r.handles) == 0 {
		return 0
	}
	return r.handles[0].Key.Generation
}

func (r *ipsecCaptureRuntime) announceAuthorityLocked() error {
	if r == nil || r.submitter == nil {
		return nil
	}
	runID, generation, permitEpoch, permitOpen, wireRows := r.authoritySnapshotLocked()
	if r.announced && r.announcedRunID == runID && r.announcedGeneration == generation &&
		r.announcedPermit == permitEpoch && r.announcedOpen == permitOpen &&
		sameReinjectQueueEpochs(r.announcedRows, wireRows) {
		return nil
	}
	if err := r.submitter.AnnounceReinject(runID, generation, permitEpoch, permitOpen, wireRows); err != nil {
		r.announced = false
		return err
	}
	r.announced = true
	r.announcedRunID = runID
	r.announcedGeneration = generation
	r.announcedPermit = permitEpoch
	r.announcedOpen = permitOpen
	r.announcedRows = append(r.announcedRows[:0], wireRows...)
	return nil
}

func (r *ipsecCaptureRuntime) installD11AuthorityOverride(runID string, permitEpoch uint64) error {
	if r == nil || r.submitter == nil {
		return errors.New("ipsec capture: D11 reinject authority unavailable")
	}
	r.authorityMu.Lock()
	defer r.authorityMu.Unlock()
	_, generation, currentEpoch, open, rows := r.authoritySnapshotLocked()
	if !open || currentEpoch == 0 || currentEpoch != permitEpoch {
		return fmt.Errorf("ipsec capture: D11 authority is not OPEN at epoch %d", permitEpoch)
	}
	r.d11Override = &d11AuthorityOverride{
		runID: runID, generation: generation, permitEpoch: permitEpoch,
		permitOpen: true, rows: append([]nfqueue.ReinjectQueueEpoch(nil), rows...),
	}
	r.d11RunID = runID
	if err := r.announceAuthorityLocked(); err != nil {
		r.d11Override = nil
		_ = r.announceAuthorityLocked()
		return fmt.Errorf("ipsec capture: D11 announce: %w", err)
	}
	return nil
}

func (r *ipsecCaptureRuntime) clearD11AuthorityOverride() error {
	if r == nil {
		return nil
	}
	r.authorityMu.Lock()
	defer r.authorityMu.Unlock()
	override := r.d11Override
	if override == nil {
		return nil
	}
	if r.submitter == nil {
		return errors.New("ipsec capture: D11 close authority unavailable")
	}
	rows := append([]nfqueue.ReinjectQueueEpoch(nil), override.rows...)
	if err := r.submitter.AnnounceReinject(
		override.runID, override.generation, override.permitEpoch, false, rows,
	); err != nil {
		return err
	}
	r.announced = true
	r.announcedRunID = override.runID
	r.announcedGeneration = override.generation
	r.announcedPermit = override.permitEpoch
	r.announcedOpen = false
	r.announcedRows = append(r.announcedRows[:0], rows...)
	r.d11Override = nil
	return nil
}

// rollbackD11 fences the selected run before actor teardown. It drains the
// pipeline's pending leases under the D11 permit epoch, but deliberately keeps
// the attestation authority override installed until queue/listener teardown
// has completed; the close owner clears and re-announces CLOSED authority only
// after that boundary.
func (r *ipsecCaptureRuntime) rollbackD11() error {
	if r == nil {
		return nil
	}
	r.authorityMu.Lock()
	override := r.d11Override
	var runID string
	var permitEpoch uint64
	if override != nil {
		runID, permitEpoch = override.runID, override.permitEpoch
	}
	r.authorityMu.Unlock()
	if override == nil {
		return nil
	}
	var firstErr error
	if r.d11Armer != nil && r.d11Armer.Status().RunID == runID {
		r.d11Armer.BeginDrain()
	}
	if r.actor != nil && r.actor.pipeline != nil {
		if err := r.actor.pipeline.CancelForD11Drain(permitEpoch); err != nil {
			firstErr = err
		}
		if err := r.actor.pipeline.DrainD11(permitEpoch, 500*time.Millisecond); err != nil &&
			firstErr == nil {
			firstErr = err
		}
	}
	// The override remains installed until close has completed queue/listener
	// teardown. Clearing it earlier would publish normal authority while the
	// old generation is still being retired.
	return firstErr
}

// finalizeD11AfterClose retains the completed ledger rows and disarms only
// after the close owner cleared the selected authority and all pending leases
// became terminal.
func (r *ipsecCaptureRuntime) finalizeD11AfterClose() {
	if r == nil || r.d11Armer == nil || r.d11Ledger == nil || r.d11RunID == "" {
		return
	}
	r.authorityMu.Lock()
	overrideActive := r.d11Override != nil
	r.authorityMu.Unlock()
	if overrideActive {
		return
	}
	arm := r.d11Armer.Status()
	if arm.RunID != r.d11RunID ||
		(arm.State != nfqueue.D11Armed.String() && arm.State != nfqueue.D11Draining.String()) {
		return
	}
	if r.d11Ledger.AllTerminal() {
		_ = r.d11Ledger.FinalizeIfTerminal()
		r.d11Armer.BeginDrain()
		r.d11Armer.Disarm()
	}
}

func (d *Daemon) d11WitnessAuthority(runtime *ipsecCaptureRuntime) (nfqueue.D11AttestationArmStatus, bool) {
	if d == nil || runtime == nil || d.d11Armer == nil {
		return nfqueue.D11AttestationArmStatus{}, false
	}
	runtime.authorityMu.Lock()
	runID, _, permitEpoch, open, _ := runtime.authoritySnapshotLocked()
	overrideActive := runtime.d11Override != nil
	runtime.authorityMu.Unlock()
	arm := d.d11Armer.Status()
	return arm, overrideActive && open &&
		runID == arm.RunID && permitEpoch == arm.PermitEpoch &&
		arm.State == nfqueue.D11Armed.String()
}

func (d *Daemon) d11AuthorityCurrentForRuntime(runtime *ipsecCaptureRuntime) bool {
	_, current := d.d11WitnessAuthority(runtime)
	return current
}

func (d *Daemon) d11AuthorityCurrent() bool {
	if d == nil {
		return false
	}
	d.ipsecCaptureMu.Lock()
	runtime := d.ipsecCapture
	d.ipsecCaptureMu.Unlock()
	return d.d11AuthorityCurrentForRuntime(runtime)
}
func sameReinjectQueueEpochs(a, b []nfqueue.ReinjectQueueEpoch) bool {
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
func (r *ipsecCaptureRuntime) close() error {
	if r == nil {
		return nil
	}
	var firstErr error
	if r.supervisor != nil {
		for _, handle := range r.handles {
			_ = r.supervisor.closeEmissionGate(handle.Number)
		}
	}
	if err := r.rollbackD11(); err != nil {
		firstErr = err
	}
	if r.zoneSnapshot != nil {
		r.zoneSnapshot.current.Store(false)
	}
	wasActive := false
	if r.actor != nil {
		wasActive = r.actor.Status().Active
		if err := r.actor.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// An actor that was only staged has not started its receive loops, so Stop
	// intentionally leaves queue ownership untouched; close those descriptors
	// here as the rollback/failed-apply path. An active actor closed its queues
	// during Stop and must not be closed a second time.
	if !wasActive {
		for _, captureQueue := range r.queues {
			if captureQueue.Queue != nil {
				if err := captureQueue.Queue.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	if r.supervisor != nil {
		for _, handle := range r.handles {
			if err := r.supervisor.retireQueue(handle, true, true); err != nil &&
				!errors.Is(err, errIpsecQueueStale) && firstErr == nil {
				firstErr = err
			}
		}
	}
	// The close owner clears the D11 join key only after actor/listener,
	// queue, and supervisor retirement have completed. This sends an explicit
	// CLOSED frame for the selected run while the reinject submitter is still
	// available. The shared S4 permit is intentionally untouched here: the F1
	// fence-before-removal gate (holdIpsecHostInputFenceForDivertTransition) is
	// the sole fence-authority owner across removal — it revokes the permit to
	// CLOSING and ACKs the host-input xfrmi DROP before the divert is removed,
	// and the permit stays CLOSING until a new divert commits or the reconciler
	// re-opens it. finalizePermitClose has no production caller in this owner
	// and must not be invented in an old-generation capture close; the queue
	// retirement above stays allocator-only for the same reason.
	revokeErr := r.clearD11AuthorityOverride()
	if revokeErr != nil {
		// A transient announce failure must not strand a live D11 authority;
		// retry once before closing the submitter, then report the retained
		// override so the caller can quarantine the generation.
		retryErr := r.clearD11AuthorityOverride()
		if retryErr != nil {
			slog.Warn("ipsec capture: D11 CLOSED authority revoke failed after retry",
				"err", retryErr)
			if firstErr == nil {
				firstErr = fmt.Errorf("D11 CLOSED authority revoke: %w (retry: %v)", revokeErr, retryErr)
			}
		}
	}
	if r.submitter != nil {
		if err := r.submitter.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	r.finalizeD11AfterClose()
	return firstErr
}

var ipsecCaptureLinkByName = netlink.LinkByName
var ipsecCaptureOpenQueue = openIpsecCaptureQueue
var ipsecCaptureNewPipeline = NewIpsecCapturePipeline

type ipsecCaptureQueuePlan struct {
	Keys         []ipsecQueueKey
	Quarantine   xnft.IpsecDivertSpec
	HasVPNConfig bool
	cfg          *config.Config
}

func (p *ipsecCaptureQueuePlan) addQuarantine(reason xnft.IpsecQuarantineReason) {
	if p == nil {
		return
	}
	p.Quarantine.QuarantineAll = true
	switch reason {
	case xnft.IpsecQuarantineReasonIFIDUnderivable:
		p.Quarantine.QuarantineReasonMask |= xnft.IpsecQuarantineMaskIFIDUnderivable
	case xnft.IpsecQuarantineReasonLinkLookup:
		p.Quarantine.QuarantineReasonMask |= xnft.IpsecQuarantineMaskLinkLookup
	case xnft.IpsecQuarantineReasonQueueOpen:
		p.Quarantine.QuarantineReasonMask |= xnft.IpsecQuarantineMaskQueueOpen
	case xnft.IpsecQuarantineReasonOwnerContested:
		p.Quarantine.QuarantineReasonMask |= xnft.IpsecQuarantineMaskOwnerContested
	case xnft.IpsecQuarantineReasonDomainOverlap:
		p.Quarantine.QuarantineReasonMask |= xnft.IpsecQuarantineMaskDomainOverlap
	default:
		p.Quarantine.QuarantineRawReason = reason
	}
}

// ipsecLifelinesForQuarantine16618 returns the management lifelines a
// QuarantineAll guard built from spec must carry (#16618). Lifelines
// already on the spec (stamped at plan finalize) win; otherwise they are
// derived from cfg, then from the daemon's live config. HostInbound-
// LifelineIngressNetdevs always contains fxp0, so even a nil config
// yields the management lifeline rather than a lifeline-free guard.
func ipsecLifelinesForQuarantine16618(d *Daemon, spec xnft.IpsecDivertSpec, cfg *config.Config) []string {
	if len(spec.LifelineNetdevs) > 0 {
		return append([]string(nil), spec.LifelineNetdevs...)
	}
	if cfg == nil && d != nil {
		cfg = d.liveConfig12169()
	}
	return dpuserspace.HostInboundLifelineIngressNetdevs(cfg)
}

// withIpsecQuarantineLifelines16618 returns spec forced to QuarantineAll
// with lifelines stamped per ipsecLifelinesForQuarantine16618.
func (d *Daemon) withIpsecQuarantineLifelines16618(spec xnft.IpsecDivertSpec, cfg *config.Config) xnft.IpsecDivertSpec {
	spec.QuarantineAll = true
	spec.LifelineNetdevs = ipsecLifelinesForQuarantine16618(d, spec, cfg)
	return spec
}

func (p *ipsecCaptureQueuePlan) finalize(generation uint64) {
	if p == nil {
		return
	}
	p.Quarantine.QuarantineGeneration = generation
	if p.cfg != nil {
		p.Quarantine.LifelineNetdevs = dpuserspace.HostInboundLifelineIngressNetdevs(p.cfg)
	}
	if !p.Quarantine.QuarantineAll {
		// #16618: keep the lifelines on the normal spec. They are not a
		// quarantine request and no normal divert rendering consults
		// them, but a QuarantineAll guard built from this spec (guarded
		// transition / recovery guard in the nftables installer) must
		// inherit them or the retained guard blackholes fxp0 input.
		// #15066: candidates collected from valid tunnels are deny-list
		// bookkeeping for a quarantine that a later reason may request.
		// With no quarantine reason they must not survive finalize, or
		// downstream predicates would read them as a quarantine request
		// and stage a box-wide DROP guard for a valid VPN.
		p.Quarantine.CandidateIfindices = nil
		return
	}
	mask := p.Quarantine.QuarantineReasonMask
	switch {
	case mask&xnft.IpsecQuarantineMaskDomainOverlap != 0:
		p.Quarantine.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonDomainOverlap
	case mask&xnft.IpsecQuarantineMaskOwnerContested != 0:
		p.Quarantine.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonOwnerContested
	case mask&xnft.IpsecQuarantineMaskQueueOpen != 0:
		p.Quarantine.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonQueueOpen
	case mask&xnft.IpsecQuarantineMaskLinkLookup != 0:
		p.Quarantine.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonLinkLookup
	case mask&xnft.IpsecQuarantineMaskIFIDUnderivable != 0:
		p.Quarantine.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonIFIDUnderivable
	default:
		p.Quarantine.QuarantinePrimaryReason = xnft.IpsecQuarantineReasonUnknown
	}
	seen := make(map[uint32]struct{}, len(p.Quarantine.CandidateIfindices))
	candidates := p.Quarantine.CandidateIfindices[:0]
	for _, ifindex := range p.Quarantine.CandidateIfindices {
		if ifindex == 0 {
			continue
		}
		if _, ok := seen[ifindex]; ok {
			continue
		}
		seen[ifindex] = struct{}{}
		candidates = append(candidates, ifindex)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })
	p.Quarantine.CandidateIfindices = candidates
}

// tunnelRef normalises a bind-interface to the unit ref the RI-member
// resolver keys on: a dotted bind already IS the ref; a bare bind names
// unit 0.
func tunnelRef(bind string) string {
	if _, _, found := strings.Cut(bind, "."); found {
		return bind
	}
	return bind + ".0"
}

// resolveIpsecTunnelMaster returns the VRF master name and kernel ifindex
// the divert and provenance registry must match for one tunnel, and ok=false
// when capture must fail closed.
//
// The configured routing-instance member is authoritative for intent: a
// tunnel listed in exactly one non-forwarding instance must render that
// instance's VRF device even if the live link has not been enslaved yet
// (#16420 — the stage previously sampled the pre-bind master and installed
// an iifname-only rule that never matches enslaved traffic). When the live
// link IS enslaved, its master must agree with the configured VRF; when it is
// not yet enslaved, the configured VRF device must already exist as a VRF link
// so its kernel ifindex is known for OriginRegistry provenance (#19391). A
// mismatch, an unresolvable master or master ifindex, an ambiguous
// (multi-instance) member, or a management-class membership fails closed. A
// tunnel with no configured member uses the live master exactly as #14974 did.
func resolveIpsecTunnelMaster(cfg *config.Config, ref, ifname string, link netlink.Link) (string, uint32, bool) {
	tunnelIndex := uint32(0)
	if link != nil && link.Attrs() != nil && link.Attrs().Index > 0 {
		tunnelIndex = uint32(link.Attrs().Index)
	}
	configured, configuredOK := configuredTunnelVRFMaster(cfg, ref, ifname)
	live := ""
	liveIndex := uint32(0)
	if link != nil && link.Attrs() != nil && link.Attrs().MasterIndex > 0 {
		masterLink, err := ipsecFenceLinkByIndex(link.Attrs().MasterIndex)
		if err != nil || masterLink == nil || masterLink.Attrs() == nil ||
			masterLink.Attrs().Name == "" || masterLink.Type() != "vrf" {
			return "", 0, false
		}
		live = masterLink.Attrs().Name
		liveIndex = uint32(link.Attrs().MasterIndex)
		if liveIndex == tunnelIndex {
			return "", 0, false
		}
	}
	if !configuredOK {
		return "", 0, false
	}
	if configured != "" {
		if live != "" {
			if live != configured {
				return "", 0, false
			}
			return configured, liveIndex, true
		}
		masterLink, err := ipsecCaptureLinkByName(configured)
		if err != nil || masterLink == nil || masterLink.Attrs() == nil ||
			masterLink.Attrs().Index <= 0 || uint32(masterLink.Attrs().Index) == tunnelIndex ||
			masterLink.Type() != "vrf" {
			return "", 0, false
		}
		return configured, uint32(masterLink.Attrs().Index), true
	}
	return live, liveIndex, true
}

// configuredTunnelVRFMaster returns the VRF device name for the single
// non-forwarding routing-instance that lists ref or ifname as a member, ""
// when no instance does, and ok=false when membership is ambiguous or reserved.
func configuredTunnelVRFMaster(cfg *config.Config, ref, ifname string) (string, bool) {
	if cfg == nil {
		return "", true
	}
	tunMap := cfg.TunnelNameMap()
	found := ""
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" || ri.InstanceType == "forwarding" || config.IsReservedRoutingInstanceName(ri.Name) {
			continue
		}
		for _, key := range config.RoutingInstanceMemberDeviceKeysForInstance(cfg, tunMap, ri) {
			if key.LinuxName == ifname || key.LinuxName == ref {
				if config.IsManagementIfName(key.LinuxName) {
					return "", false
				}
				dev := "vrf-" + ri.Name
				if found != "" && found != dev {
					return "", false
				}
				found = dev
			}
		}
	}
	return found, true
}

func buildIpsecCaptureQueuePlan(cfg *config.Config, generation uint64) (ipsecCaptureQueuePlan, error) {
	var plan ipsecCaptureQueuePlan
	if cfg == nil || generation == 0 {
		return plan, nil
	}
	plan.cfg = cfg
	names := make([]string, 0, len(cfg.Security.IPsec.VPNs))
	for name := range cfg.Security.IPsec.VPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	plan.HasVPNConfig = len(names) != 0
	type validTunnel struct {
		name, bind    string
		ifID, ifindex uint32
		master        string
		masterIfindex uint32
	}
	valid := make([]validTunnel, 0, len(names))
	for _, name := range names {
		vpn := cfg.Security.IPsec.VPNs[name]
		if vpn == nil || vpn.BindInterface == "" {
			plan.addQuarantine(xnft.IpsecQuarantineReasonIFIDUnderivable)
			continue
		}
		ifname, ifID := config.XFRMIfNameAndID(vpn.BindInterface)
		if ifID == 0 || ifname == "" {
			plan.addQuarantine(xnft.IpsecQuarantineReasonIFIDUnderivable)
			continue
		}
		link, err := ipsecCaptureLinkByName(ifname)
		if err != nil || link == nil || link.Attrs() == nil || link.Attrs().Index <= 0 {
			plan.addQuarantine(xnft.IpsecQuarantineReasonLinkLookup)
			continue
		}
		ifindex := uint32(link.Attrs().Index)
		master, masterIfindex, masterOK := resolveIpsecTunnelMaster(cfg, tunnelRef(vpn.BindInterface), ifname, link)
		if !masterOK {
			plan.addQuarantine(xnft.IpsecQuarantineReasonLinkLookup)
			continue
		}
		valid = append(valid, validTunnel{
			name: name, bind: vpn.BindInterface, ifID: ifID, ifindex: ifindex,
			master: master, masterIfindex: masterIfindex,
		})
		plan.Quarantine.CandidateIfindices = append(plan.Quarantine.CandidateIfindices, ifindex)
	}
	// Every distinct VPN claimant sharing one if_id is contested, including
	// two VPNs that authored the same bind string.
	owners := make(map[uint32]map[string]struct{}, len(valid))
	for _, tunnel := range valid {
		if owners[tunnel.ifID] == nil {
			owners[tunnel.ifID] = make(map[string]struct{})
		}
		owners[tunnel.ifID][tunnel.name] = struct{}{}
	}
	for _, claimants := range owners {
		if len(claimants) > 1 {
			plan.addQuarantine(xnft.IpsecQuarantineReasonOwnerContested)
		}
	}
	for _, tunnel := range valid {
		for _, class := range []struct {
			family ipsecQueueFamily
			hook   ipsecQueueHook
		}{
			{ipsecFamilyInet, ipsecHookForward},
			{ipsecFamilyInet, ipsecHookInput},
			{ipsecFamilyBridge, ipsecHookForward},
			{ipsecFamilyBridge, ipsecHookInput},
		} {
			plan.Keys = append(plan.Keys, ipsecQueueKey{
				Generation:    generation,
				Family:        class.family,
				Hook:          class.hook,
				Owner:         tunnel.name,
				STN:           tunnel.bind,
				Ifindex:       int(tunnel.ifindex),
				Master:        tunnel.master,
				MasterIfindex: int(tunnel.masterIfindex),
			})
		}
	}
	plan.finalize(generation)
	return plan, nil
}
func ipsecCaptureQueueKeys(cfg *config.Config, generation uint64) ([]ipsecQueueKey, error) {
	plan, err := buildIpsecCaptureQueuePlan(cfg, generation)
	if err != nil {
		return nil, err
	}
	return plan.Keys, nil
}

func openIpsecCaptureQueue(number uint16, family ipsecQueueFamily) (*nfqueue.Queue, error) {
	if family == ipsecFamilyBridge {
		return nfqueue.OpenFamily(number, unix.AF_BRIDGE)
	}
	return nfqueue.Open(number)
}

func ipsecCaptureReinjectSocketPaths(controlSocket string) (string, string) {
	return config.UserspaceReinjectSocketPaths(controlSocket)
}

func stagedIpsecQuarantineRuntime(d *Daemon, generation uint64, spec xnft.IpsecDivertSpec) *ipsecCaptureRuntime {
	if spec.QuarantineGeneration == 0 {
		spec.QuarantineGeneration = generation
	}
	runID := spec.RunID
	if runID == "" {
		runID = ipsecCaptureProcessRunID
	}
	return &ipsecCaptureRuntime{
		supervisor:      d.ipsecS4,
		spec:            spec,
		runID:           runID,
		stageGeneration: generation,
	}
}

func closeStagedCaptureQueues(queues []IpsecCaptureQueue) {
	for _, captureQueue := range queues {
		if captureQueue.Queue != nil {
			_ = captureQueue.Queue.Close()
		}
	}
}

// stageIpsecCapture allocates, binds, and validates a complete generation but
// does not install nftables or start receive loops. A per-VPN failure is
// retained in the generation-wide quarantine spec; valid VPN metadata is still
// collected so the nft guard can deny every known candidate ifindex.
func (d *Daemon) stageIpsecCapture(cfg *config.Config) (old, staged *ipsecCaptureRuntime, err error) {
	if d == nil {
		return nil, nil, nil
	}
	d.ipsecCaptureMu.Lock()
	defer d.ipsecCaptureMu.Unlock()
	old = d.ipsecCapture
	d.ipsecCaptureStaged = nil
	d.ipsecCaptureStagePending = false
	if d.ipsecS4 == nil {
		d.ipsecS4 = newIpsecSupervisor()
	}
	generation := d.ipsecCaptureStageGeneration + 1
	d.ipsecCaptureStageGeneration = generation
	d.ipsecCaptureSnapshotLandedGeneration = 0
	plan, err := buildIpsecCaptureQueuePlan(cfg, generation)
	if err != nil {
		return old, old, err
	}
	keys := plan.Keys
	// #16420: ipsecQueueKey.Master is the divert render input, so a key set
	// whose Master differs from the installed runtime's is a NEW generation
	// even when every other field matches — sameKeys must not suppress it.
	// (sameKeys already compares Master via ipsecQueueKey equality; this
	// comment pins that Master is load-bearing for the no-op gate.)
	if !plan.Quarantine.QuarantineAll && old != nil && old.sameKeys(keys) && !old.spec.QuarantineAll {
		// Queue provenance deliberately excludes zone. A zone-only rezone
		// nevertheless changes the authority paired with those queues, so
		// rotate the capture generation before its snapshot can be accepted.
		candidateZones := buildPMechZoneSnapshot(cfg, old.handles, old.generation(), uint32(old.generation()))
		if samePMechTunnelZones(old.zoneSnapshot, candidateZones) {
			return old, old, nil
		}
	}
	var runID string
	if plan.Quarantine.QuarantineAll || len(keys) != 0 {
		var identityErr error
		runID, identityErr = ipsecCaptureRunID9506()
		if identityErr != nil {
			return old, old, identityErr
		}
		plan.Quarantine.RunID = runID
		if ipsecCaptureDurableIdentityEnabled9506() {
			plan.Quarantine.LabelSchema = xnft.IpsecDivertLabelSchema9506
		}
	}
	if plan.Quarantine.QuarantineAll {
		staged = stagedIpsecQuarantineRuntime(d, generation, plan.Quarantine)
		d.ipsecCaptureStaged = staged
		d.ipsecCaptureStagePending = true
		return old, staged, nil
	}
	if len(keys) == 0 {
		if old == nil {
			if d.ipsecCaptureKernelOrphaned {
				// #14696: kernel still holds quarantine/divert tables
				// from a failed guarded transition; keep the stage
				// pending so commit attempts their removal.
				d.ipsecCaptureStagePending = true
			}
			return old, nil, nil
		}
		d.ipsecCaptureStagePending = true
		return old, nil, nil
	}
	handles := make([]ipsecQueueHandle, 0, len(keys))
	cleanupHandles := func() {
		for _, handle := range handles {
			_ = d.ipsecS4.retireQueue(handle, true, true)
		}
	}
	// quarantineWith builds the fail-closed QUEUE_OPEN/Unknown runtime.
	// #16699: the wrapped stage error is RETURNED (not discarded) when the
	// reason is QueueOpen, so an over-cap or queue-alloc/open/submit
	// failure fails the apply visibly via captureStageErr instead of
	// silently installing a box-wide quarantine under a successful
	// commit. The staged quarantine runtime is still installed by
	// commitIpsecCaptureStage (fail-closed); only the error propagation
	// changes. Unknown-reason quarantines (origin registry / pipeline /
	// divert-spec construction) keep their nil return: they are not the
	// QUEUE_OPEN capacity/queue-open class the issue scopes, and their
	// staged runtime already carries the quarantine reason.
	quarantineWith := func(reason xnft.IpsecQuarantineReason, stageErr error) (*ipsecCaptureRuntime, error) {
		plan.addQuarantine(reason)
		plan.finalize(generation)
		rt := stagedIpsecQuarantineRuntime(d, generation, plan.Quarantine)
		if reason == xnft.IpsecQuarantineReasonQueueOpen && stageErr != nil {
			return rt, fmt.Errorf("ipsec capture: queue-open quarantine (generation %d): %w", generation, stageErr)
		}
		return rt, nil
	}
	// A single generation is bounded to the supported tunnel count. The
	// allocator holds two generations (old + staged), so without this
	// bound one oversized stage could consume both generations' capacity
	// and a later legitimate stage would quarantine (#15068).
	stagedGenerationHandles := d.ipsecS4.generationQueueHandleCount(generation)
	for _, key := range keys {
		if stagedGenerationHandles >= ipsecCaptureMaxGenerationHandles {
			cleanupHandles()
			staged, err = quarantineWith(xnft.IpsecQuarantineReasonQueueOpen, fmt.Errorf("%w: %d distinct route-based VPN capture tunnels exceed the supported limit of %d per capture generation (#16699)", errIpsecQueueExhausted, len(keys)/ipsecCaptureQueuesPerTunnel, ipsecCaptureMaxTunnels))
			d.ipsecCaptureStaged = staged
			d.ipsecCaptureStagePending = true
			return old, staged, err
		}
		handle, allocErr := d.ipsecS4.allocateQueue(key)
		if allocErr != nil {
			cleanupHandles()
			staged, err = quarantineWith(xnft.IpsecQuarantineReasonQueueOpen, allocErr)
			d.ipsecCaptureStaged = staged
			d.ipsecCaptureStagePending = true
			return old, staged, err
		}
		handles = append(handles, handle)
		stagedGenerationHandles++
	}
	registry := new(nfqueue.OriginRegistry)
	if registerErr := ipsecCaptureRegisterOrigins(registry, handles); registerErr != nil {
		cleanupHandles()
		staged, _ = quarantineWith(xnft.IpsecQuarantineReasonUnknown, registerErr)
		d.ipsecCaptureStaged = staged
		d.ipsecCaptureStagePending = true
		return old, staged, nil
	}
	queues := make([]IpsecCaptureQueue, 0, len(handles))
	for _, handle := range handles {
		queue, openErr := ipsecCaptureOpenQueue(handle.Number, handle.Key.Family)
		if openErr != nil {
			closeStagedCaptureQueues(queues)
			cleanupHandles()
			staged, err = quarantineWith(xnft.IpsecQuarantineReasonQueueOpen, openErr)
			d.ipsecCaptureStaged = staged
			d.ipsecCaptureStagePending = true
			return old, staged, err
		}
		queues = append(queues, IpsecCaptureQueue{
			Queue:              queue,
			QueueNumber:        handle.Number,
			Tunnel:             uint32(handle.Key.Ifindex),
			VRF:                uint32(handle.Key.MasterIfindex),
			Generation:         handle.Key.Generation,
			SnapshotGeneration: handle.Key.Generation,
			ConfigGeneration:   handle.Key.Generation,
			FIBGeneration:      uint32(handle.Key.Generation),
			QueueEpoch:         handle.Epoch,
		})
	}
	vrfWarned := make(map[string]struct{})
	for _, handle := range handles {
		if handle.Key.Master == "" {
			continue
		}
		key := handle.Key.Owner + "\x00" + handle.Key.STN + "\x00" + handle.Key.Master
		if _, seen := vrfWarned[key]; seen {
			continue
		}
		vrfWarned[key] = struct{}{}
		slog.Warn("ipsec capture: VRF-enslaved route-based VPN plaintext will be dropped with D11 OTHER_DOMAIN (adjudicated TUN re-entry supports main table only, #19391)",
			"vpn", handle.Key.Owner, "tunnel", handle.Key.STN,
			"vrf", handle.Key.Master, "vrf_ifindex", handle.Key.MasterIfindex,
			"tunnel_ifindex", handle.Key.Ifindex)
	}
	zoneSnapshot := buildPMechZoneSnapshot(cfg, handles, generation, uint32(generation))
	submitPath, completePath := ipsecCaptureReinjectSocketPaths(dpuserspace.DefaultControlSocketPath(cfg))
	submitter, submitErr := nfqueue.NewSocketReinjectSubmitter(submitPath, completePath)
	if submitErr != nil {
		closeStagedCaptureQueues(queues)
		cleanupHandles()
		staged, err = quarantineWith(xnft.IpsecQuarantineReasonQueueOpen, submitErr)
		d.ipsecCaptureStaged = staged
		d.ipsecCaptureStagePending = true
		return old, staged, err
	}
	queueEpochs := make(map[uint16]uint64, len(handles))
	for _, handle := range handles {
		queueEpochs[handle.Number] = handle.Epoch
	}
	var stagedRuntime *ipsecCaptureRuntime
	attestation := (*nfqueue.D11AttestationConfig)(nil)
	if d.d11Armer != nil && d.d11Ledger != nil {
		attestation = &nfqueue.D11AttestationConfig{
			Armer: d.d11Armer, Ledger: d.d11Ledger,
			AuthorityCurrent: func() bool {
				return d.d11AuthorityCurrentForRuntime(stagedRuntime)
			},
			OriginValid: func(origin nfqueue.CaptureOrigin) bool {
				for _, handle := range handles {
					family := nfqueue.CaptureFamilyInet
					if handle.Key.Family == ipsecFamilyBridge {
						family = nfqueue.CaptureFamilyBridge
					}
					hook := nfqueue.CaptureHookForward
					if handle.Key.Hook == ipsecHookInput {
						hook = nfqueue.CaptureHookInput
					}
					if origin.Family == family && origin.Hook == hook &&
						origin.Owner == handle.Key.Owner &&
						origin.STN == handle.Key.STN &&
						origin.OwnedIfindex == uint32(handle.Key.Ifindex) &&
						origin.MasterIfindex == uint32(handle.Key.MasterIfindex) {
						return true
					}
				}
				return false
			},
		}
	}
	var missingD11EventBufferLogged sync.Once
	denyEvents := nfqueue.DenyEventSinkFunc(func(event nfqueue.IpsecInnerDeny) bool {
		if !event.Reason.Valid() {
			return false
		}
		if d.eventBuf == nil {
			missingD11EventBufferLogged.Do(func() {
				slog.Error("ipsec capture: D11 deny event could not reach the operator event buffer",
					"tunnel", event.Tunnel, "reason", event.Reason.String())
			})
			return false
		}
		d.eventBuf.Add(logging.EventRecord{
			Time:         time.Now(),
			Type:         "POLICY_DENY",
			Action:       "deny",
			Reason:       "D11 " + event.Reason.String(),
			IngressIface: event.Tunnel,
		})
		return true
	})
	actor, actorErr := ipsecCaptureNewPipeline(IpsecCapturePipelineConfig{
		Supervisor:  d.ipsecS4,
		Registry:    registry,
		QueueEpochs: queueEpochs,
		Queues:      queues,
		RunID:       runID,
		Pipeline: nfqueue.CapturePipelineConfig{
			Phase:           nfqueue.PipelineEnforcing,
			HandoffCap:      16384,
			BatchCap:        64,
			MaxFlowInFlight: nfqueue.DefaultProductionMaxFlowInFlight,
			Submitter:       submitter,
			Attestation:     attestation,
			DenyEvents:      denyEvents,
			ZoneEvaluator:   nfqueue.DefaultZoneEvaluator{},
			ZoneSnapshot:    zoneSnapshot,
		},
	})
	if actorErr != nil {
		closeStagedCaptureQueues(queues)
		cleanupHandles()
		_ = submitter.Close()
		staged, _ = quarantineWith(xnft.IpsecQuarantineReasonUnknown, actorErr)
		d.ipsecCaptureStaged = staged
		d.ipsecCaptureStagePending = true
		return old, staged, nil
	}
	spec, specErr := ipsecCaptureDivertSpecWithQuarantine(handles, plan.Quarantine)
	if specErr != nil {
		closeStagedCaptureQueues(queues)
		cleanupHandles()
		_ = submitter.Close()
		staged, _ = quarantineWith(xnft.IpsecQuarantineReasonUnknown, specErr)
		d.ipsecCaptureStaged = staged
		d.ipsecCaptureStagePending = true
		return old, staged, nil
	}
	spec.RunID = runID
	if ipsecCaptureDurableIdentityEnabled9506() {
		spec.LabelSchema = xnft.IpsecDivertLabelSchema9506
	}
	staged = &ipsecCaptureRuntime{
		supervisor:      d.ipsecS4,
		handles:         handles,
		queues:          queues,
		registry:        registry,
		actor:           actor,
		submitter:       submitter,
		spec:            spec,
		runID:           actor.Status().RunID,
		stageGeneration: generation,
		zoneSnapshot:    zoneSnapshot,
		d11Armer:        d.d11Armer,
		d11Ledger:       d.d11Ledger,
		d11Invalidate: func(reason string) {
			if d.d11Armer != nil {
				d.d11Armer.BeginDrain()
			}
			if d.d11Ledger != nil {
				d.d11Ledger.MarkVoid(reason)
			}
		},
	}
	stagedRuntime = staged
	d.ipsecCaptureStaged = staged
	d.ipsecCaptureStagePending = true
	return old, staged, nil
}

func lockIpsecCaptureAuthority(current, next *ipsecCaptureRuntime) func() {
	if current != nil {
		current.authorityMu.Lock()
	}
	if next != nil && next != current {
		next.authorityMu.Lock()
	}
	return func() {
		if next != nil && next != current {
			next.authorityMu.Unlock()
		}
		if current != nil {
			current.authorityMu.Unlock()
		}
	}
}

func (d *Daemon) restoreIpsecCaptureRuntime(runtime *ipsecCaptureRuntime) {
	if d == nil {
		return
	}
	d.ipsecCapturePublishMu.Lock()
	defer d.ipsecCapturePublishMu.Unlock()
	d.ipsecCaptureMu.Lock()
	current := d.ipsecCapture
	d.ipsecCaptureMu.Unlock()
	unlock := lockIpsecCaptureAuthority(current, runtime)
	defer unlock()
	if current != nil {
		current.announced = false
	}
	if runtime != nil {
		runtime.announced = false
	}
	d.ipsecCaptureMu.Lock()
	d.ipsecCapture = runtime
	d.ipsecCaptureStaged = nil
	d.ipsecCaptureStagePending = false
	d.ipsecCaptureAuthorityRevision.Add(1)
	d.ipsecCaptureMu.Unlock()
}

func (d *Daemon) publishIpsecCaptureCommitted(runtime *ipsecCaptureRuntime) {
	if d == nil {
		return
	}
	d.ipsecCapturePublishMu.Lock()
	defer d.ipsecCapturePublishMu.Unlock()
	d.ipsecCaptureMu.Lock()
	current := d.ipsecCapture
	d.ipsecCaptureMu.Unlock()
	unlock := lockIpsecCaptureAuthority(current, runtime)
	defer unlock()
	if current != nil {
		current.announced = false
	}
	if runtime != nil && runtime != current {
		runtime.announced = false
	}
	d.ipsecCaptureMu.Lock()
	d.ipsecCapture = runtime
	d.ipsecCaptureStaged = nil
	d.ipsecCaptureStagePending = false
	d.ipsecCaptureAuthorityRevision.Add(1)
	d.ipsecCaptureMu.Unlock()
}

func (d *Daemon) rollbackIpsecCaptureStage(old, staged *ipsecCaptureRuntime) error {
	if d == nil {
		return nil
	}
	d.restoreIpsecCaptureRuntime(old)
	if staged == nil {
		return nil
	}
	return staged.close()

}

// captureAuthorityRepublisher is the minimal userspace capability needed to
// heal a helper that may have accepted a staged capture snapshot before the
// daemon rolled back its divert/queue runtime.
type captureAuthorityRepublisher interface {
	RepublishCurrentCaptureAuthority() (published bool, err error)
	BumpFIBGeneration() (uint32, error)
}

// healIpsecCaptureAuthorityAfterRollback republishes CURRENT capture authority
// after a stage the helper may have ACKed ends uncommitted (#10485 M4). The
// caller must invoke this only after the rollback has settled (pending
// cleared, previous runtime restored) so the provider serves the rolled-back
// authority the helper must converge to — never the retired staged rows.
//
// The heal is deliberately unconditional on the landed token: a snapshot can
// be installed on the helper without marking the stage landed (the deferred-
// worker capture skip in markAppliedSnapshotLocked), so gating on landed
// would skip exactly the incoherent case. Coherent cases are safe by
// construction: the current-snapshot republish restamps capture authority
// from the live provider and duplicate-skips when content already matches,
// so an already-converged helper costs one hash and no wire publish.
//
// A failed heal returns an error for the caller to join into the commit
// verdict; the commit is already failing on every path that reaches the
// rollback, so reporting the heal failure can only add diagnosis, never flip
// success.
func (d *Daemon) healIpsecCaptureAuthorityAfterRollback(_ *config.Config) error {
	if d == nil {
		return nil
	}
	pub, ok := d.dataplane().(captureAuthorityRepublisher)
	if !ok {
		// Helperless (no userspace dataplane publisher): no helper holds
		// staged rows, so there is nothing to converge.
		return nil
	}
	published, err := pub.RepublishCurrentCaptureAuthority()
	if err != nil {
		slog.Warn("ipsec capture: post-rollback authority republish failed; the helper may hold retired rows until the next apply",
			"err", err)
		return fmt.Errorf("ipsec capture: post-rollback authority republish: %w", err)
	}
	if !published {
		// Duplicate-skip: the helper already enforces content equivalent
		// to current authority. Converged; do not churn flow caches.
		return nil
	}
	if _, err := pub.BumpFIBGeneration(); err != nil {
		slog.Warn("ipsec capture: FIB generation bump unconfirmed after post-rollback republish",
			"err", err)
		return fmt.Errorf("ipsec capture: post-rollback FIB generation bump: %w", err)
	}
	return nil
}

type ipsecCaptureGuardedInstaller interface {
	InstallIpsecDivertWithDrain(xnft.IpsecDivertSpec, func() error) error
}

type ipsecCaptureQuarantineInstaller interface {
	InstallIpsecQuarantineGuard(xnft.IpsecDivertSpec) error
}

// ipsecCaptureGuardVerifier re-verifies that a two-family quarantine
// guard table actually exists (#16703). The guarded-failure path
// consults it before retiring the old actor: the installer contract
// claims a guard is retained on post-ACK failures, but a guard install
// that itself failed (e.g. a kernel-rejected ruleset) leaves no guard,
// and retiring the old actor then orphans the old divert table onto
// stopped NFQUEUE listeners with no deny authority replacing it.
type ipsecCaptureGuardVerifier interface {
	VerifyIpsecQuarantineGuard() error
}

// commitIpsecCaptureStage installs the divert atomically before starting the
// actor. The old generation remains live until the new nftables transaction and
// receive loops are both ready; every failure restores the old pointer and
func (d *Daemon) commitIpsecCaptureStage(old, staged *ipsecCaptureRuntime) error {
	if d == nil {
		return nil
	}
	d.ipsecCaptureMu.Lock()
	pending := d.ipsecCaptureStagePending
	d.ipsecCaptureMu.Unlock()
	if !pending {
		return nil
	}
	if nftInst() == nil {
		_ = d.rollbackIpsecCaptureStage(old, staged)
		return errors.New("ipsec capture: nftables installer is unavailable")
	}
	if staged == nil {
		var owner *xnft.IpsecDivertSpec
		var extraMasters []string
		if old != nil {
			owner = &old.spec
			extraMasters = ipsecDivertSpecMasters9506(old.spec)
		}
		d.ipsecCaptureRemovalPending.Store(true)
		if err := d.holdIpsecHostInputFenceForDivertTransition(extraMasters); err != nil {
			if old != nil {
				d.ipsecCaptureRemovalPending.Store(false)
			}
			d.restoreIpsecCaptureRuntime(old)
			return fmt.Errorf("ipsec capture: hold host-input fence before divert removal: %w", err)
		}
		if err := removeIpsecDivert9506(owner); err != nil {
			reverifyErr := d.holdIpsecHostInputFenceForDivertTransition(extraMasters)
			removeErr := fmt.Errorf("ipsec capture: remove divert: %w", err)
			if reverifyErr != nil {
				// A failed netlink flush is ambiguous: do not let a stale fence
				// ACK reopen the permit after a possibly-successful removal.
				d.ipsecOverlayAcked.Store(nil)
				fallbackSpec := xnft.IpsecDivertSpec{QuarantineAll: true}
				if old != nil {
					fallbackSpec = old.spec
				}
				// #16618: the fallback guard must carry lifelines even
				// when old.spec is a lifeline-free normal spec.
				fallbackSpec = d.withIpsecQuarantineLifelines16618(fallbackSpec, nil)
				guardErr := installIpsecQuarantine9506(fallbackSpec)
				d.restoreIpsecCaptureRuntime(old)
				d.ipsecCaptureRemovalPending.Store(true)
				if guardErr != nil {
					return errors.Join(removeErr,
						fmt.Errorf("ipsec capture: re-verify host-input fence after failed divert removal: %w", reverifyErr),
						fmt.Errorf("ipsec capture: install verified quarantine after ambiguous removal: %w", guardErr))
				}
				return errors.Join(removeErr,
					fmt.Errorf("ipsec capture: re-verify host-input fence after failed divert removal: %w", reverifyErr))
			}
			// The prior runtime remains published, but keep OPEN barred until
			// a later successful divert commit resolves the ambiguous removal.
			d.restoreIpsecCaptureRuntime(old)
			d.ipsecCaptureRemovalPending.Store(true)
			return removeErr
		}
		d.publishIpsecCaptureCommitted(nil)
		d.clearIpsecKernelQuarantineOrphaned()
		d.ipsecCaptureRemovalPending.Store(false)
		if old != nil {
			if err := old.close(); err != nil {
				return fmt.Errorf("ipsec capture: retire old generation: %w", err)
			}
		}
		return nil
	}
	installSpec, err := ipsecCaptureInstallSpec9506(staged.spec)
	if err != nil {
		_ = d.rollbackIpsecCaptureStage(old, staged)
		return fmt.Errorf("ipsec capture: allocate divert identity: %w", err)
	}
	staged.spec = installSpec
	oldRetired := false
	drainAttempted := false
	guarded, canGuard := nftInstIpsecGuarded()
	if old != nil && canGuard {
		err := guarded.InstallIpsecDivertWithDrain(staged.spec, func() error {
			drainAttempted = true
			err := old.close()
			if err == nil {
				oldRetired = true
			}
			return err
		})
		if err != nil {
			// A failed initial guard setup can return before the drain
			// callback, leaving the old actor and divert generation
			// untouched. If neither readback nor the explicit fallback
			// install verifies a guard, retain that prior authority; once
			// drain starts, actor teardown may be partial and the
			// quarantine/orphan path is needed.
			guardVerified := false
			if verifier, ok := nftInst().(ipsecCaptureGuardVerifier); ok {
				if verifyErr := verifier.VerifyIpsecQuarantineGuard(); verifyErr == nil {
					guardVerified = true
				} else {
					slog.Warn("ipsec capture: quarantine guard absent after failed guarded transition; attempting explicit guard install", "err", verifyErr)
				}
			}
			if !guardVerified {
				if guardErr := d.installIpsecQuarantineForDaemon16618(staged.spec); guardErr != nil {
					slog.Warn("ipsec capture: explicit quarantine guard install after failed guarded transition failed", "err", guardErr)
				} else {
					guardVerified = true
				}
			}
			if !guardVerified && !drainAttempted {
				_ = d.rollbackIpsecCaptureStage(old, staged)
				return fmt.Errorf("ipsec capture: guarded divert transition: %w (no quarantine guard verified)", err)
			}
			if !oldRetired {
				_ = old.close()
			}
			d.markIpsecKernelQuarantineOrphaned()
			d.restoreIpsecCaptureRuntime(nil)
			_ = staged.close()
			if !guardVerified {
				return fmt.Errorf("ipsec capture: guarded divert transition: %w (no quarantine guard verified)", err)
			}
			return fmt.Errorf("ipsec capture: guarded divert transition: %w", err)
		}
	} else {
		if err := nftInst().InstallIpsecDivert(staged.spec); err != nil {
			_ = d.rollbackIpsecCaptureStage(old, staged)
			return fmt.Errorf("ipsec capture: install divert: %w", err)
		}
	}
	if staged.actor != nil {
		if err := staged.actor.Start(); err != nil {
			// A post-drain actor failure must leave a two-family DROP
			// authority. Never remove both tables and fall through.
			if old != nil && !oldRetired {
				rollbackSpec, identityErr := ipsecCaptureInstallSpec9506(old.spec)
				rollbackOK := false
				if identityErr == nil {
					if rollbackErr := nftInst().InstallIpsecDivert(rollbackSpec); rollbackErr != nil {
						slog.Warn("ipsec capture: old divert rollback install failed", "err", rollbackErr)
					} else {
						rollbackOK = true
						old.spec = rollbackSpec
					}
				} else {
					slog.Warn("ipsec capture: old divert rollback identity allocation failed", "err", identityErr)
				}
				if rollbackOK {
					_ = d.rollbackIpsecCaptureStage(old, staged)
				} else {
					// Never restore old as an authority after a failed
					// kernel reinstall. Keep/attempt deny-first authority.
					if quarantineErr := d.installIpsecQuarantineForDaemon16618(staged.spec); quarantineErr != nil {
						slog.Warn("ipsec capture: quarantine fallback after rollback failure failed", "err", quarantineErr)
					}
					d.markIpsecKernelQuarantineOrphaned()
					d.restoreIpsecCaptureRuntime(nil)
					_ = staged.close()
				}
			} else {
				if quarantineErr := d.installIpsecQuarantineForDaemon16618(staged.spec); quarantineErr != nil {
					slog.Warn("ipsec capture: quarantine fallback identity allocation failed", "err", quarantineErr)
				}
				d.markIpsecKernelQuarantineOrphaned()
				d.restoreIpsecCaptureRuntime(nil)
				_ = staged.close()
			}
			return fmt.Errorf("ipsec capture: start actor: %w", err)
		}
	}
	d.publishIpsecCaptureCommitted(staged)
	d.clearIpsecKernelQuarantineOrphaned()
	d.ipsecCaptureRemovalPending.Store(false)
	if old != nil && !oldRetired {
		if err := old.close(); err != nil {
			return fmt.Errorf("ipsec capture: retire old generation: %w", err)
		}
	}
	return nil
}
func (d *Daemon) reconcileIpsecCaptureAuthority() error {
	return d.reconcileIpsecCaptureAuthorityWithHook(nil)
}

func (d *Daemon) reconcileIpsecCaptureAuthorityWithHook(afterSample func()) error {
	if d == nil {
		return nil
	}
	d.ipsecCaptureMu.Lock()
	runtime := d.ipsecCapture
	revision := d.ipsecCaptureAuthorityRevision.Load()
	d.ipsecCaptureMu.Unlock()
	if runtime == nil {
		return nil
	}
	if afterSample != nil {
		afterSample()
	}
	runtime.authorityMu.Lock()
	defer runtime.authorityMu.Unlock()
	d.ipsecCaptureMu.Lock()
	current := d.ipsecCapture
	currentRevision := d.ipsecCaptureAuthorityRevision.Load()
	d.ipsecCaptureMu.Unlock()
	if current != runtime || currentRevision != revision {
		return nil
	}
	return runtime.announceAuthorityLocked()
}

func (d *Daemon) markIpsecKernelQuarantineOrphaned() {
	if d == nil {
		return
	}
	d.ipsecCaptureMu.Lock()
	d.ipsecCaptureKernelOrphaned = true
	d.ipsecCaptureMu.Unlock()
}

func (d *Daemon) clearIpsecKernelQuarantineOrphaned() {
	if d == nil {
		return
	}
	d.ipsecCaptureMu.Lock()
	d.ipsecCaptureKernelOrphaned = false
	d.ipsecCaptureMu.Unlock()
}

func (d *Daemon) ipsecKernelQuarantineOrphaned() bool {
	if d == nil {
		return false
	}
	d.ipsecCaptureMu.Lock()
	defer d.ipsecCaptureMu.Unlock()
	return d.ipsecCaptureKernelOrphaned
}

func (d *Daemon) shutdownIpsecCapture() {
	if d == nil {
		return
	}
	d.ipsecCaptureMu.Lock()
	active := d.ipsecCapture
	staged := d.ipsecCaptureStaged
	orphaned := d.ipsecCaptureKernelOrphaned
	d.ipsecCaptureMu.Unlock()
	if active == nil && staged == nil && !orphaned {
		return
	}
	if nftInst() != nil {
		var owner *xnft.IpsecDivertSpec
		remove := true
		if active != nil {
			owner = &active.spec
			d.ipsecCaptureRemovalPending.Store(true)
			if err := d.holdIpsecHostInputFenceForDivertTransition(ipsecDivertSpecMasters9506(active.spec)); err != nil {
				slog.Warn("ipsec capture shutdown: retaining divert because host-input fence was not acknowledged", "err", err)
				remove = false
			}
		}
		if remove {
			removeErr := removeIpsecDivert9506(owner)
			if removeErr == nil && orphaned && active == nil {
				d.clearIpsecKernelQuarantineOrphaned()
			}
			if removeErr != nil {
				err := removeErr
				slog.Warn("ipsec capture shutdown: remove divert failed", "err", err)
				if active != nil {
					if verifyErr := d.holdIpsecHostInputFenceForDivertTransition(ipsecDivertSpecMasters9506(active.spec)); verifyErr != nil {
						slog.Warn("ipsec capture shutdown: fence re-readback failed after divert removal error; installing quarantine",
							"err", verifyErr)
						d.ipsecOverlayAcked.Store(nil)
						if guardErr := d.installIpsecQuarantineForDaemon16618(active.spec); guardErr != nil {
							slog.Warn("ipsec capture shutdown: verified quarantine fallback failed after ambiguous removal",
								"err", guardErr)
						}
					}
				}
			}
		}
	}
	d.restoreIpsecCaptureRuntime(nil)
	if staged != nil && staged != active {
		if err := staged.close(); err != nil {
			slog.Warn("ipsec capture shutdown: close staged generation failed", "err", err)
		}
	}
	if active != nil {
		if err := active.close(); err != nil {
			slog.Warn("ipsec capture shutdown: close active generation failed", "err", err)
		}
	}
}
