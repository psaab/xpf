package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// listener_vrf_16709.go — #16709: SO_BINDTODEVICE-scoped binds for
// web-management legs whose address lives in a VRF.
//
// fxp0 (and every management-class interface) is enslaved to vrf-mgmt, and
// a tenant interface can be enslaved to vrf-<instance>. An address on a
// VRF slave exists only in that VRF's local table, so the pre-#16709
// unscoped net.Listen("tcp", "<slave-ip>:443") was refused with
// EADDRNOTAVAIL on every apply: `web-management http|https interface
// fxp0.0` — the usual Junos idiom — could never serve IPv4 or global
// IPv6, and because the HTTP IPv4 leg is first, HTTP Start failed with
// nothing serving. tcp_l3mdev_accept does not help: it lets a WILDCARD
// socket accept through a VRF, but a bind to a specific VRF-slave
// address is still checked against the main local table.
//
// The fix scopes such legs to the VRF MASTER device (vrf-mgmt /
// vrf-<name>), exactly as the grpcapi fabric listener does
// (pkg/grpcapi/server.go): SO_BINDTODEVICE on the master makes the
// VRF's local table authoritative for the bind and for accepted
// traffic. Default-VRF legs stay unscoped. A link-local leg already
// carries its zone (the slave interface name); binding it through the
// VRF master as well is harmless and keeps one scope per interface.

// bindDeviceMap is the immutable address->device snapshot behind
// Server.bindDevices. It is replaced wholesale by SetBindDevices and
// never mutated in place, so concurrent binds read it lock-free.
type bindDeviceMap struct {
	m map[string]string
}

func cloneBindDevices(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for addr, dev := range in {
		if dev != "" {
			out[addr] = dev
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// bindDeviceFor returns the SO_BINDTODEVICE device for addr, or "" when
// the leg binds unscoped (no entry, nil snapshot, or bare fixture).
func (s *Server) bindDeviceFor(addr string) string {
	p := s.bindDevices.Load()
	if p == nil {
		return ""
	}
	return p.m[addr]
}

// SetBindDevices replaces the address->device scope snapshot. The
// daemon calls it (via the management reconciler) BEFORE the leg
// reconciles that consume it, so a scope change and the rebind it
// forces land in the same reconcile pass. Legs whose recorded scope
// already matches are not bounced — reconcileLegsLocked compares the
// live legs' scopes against this snapshot.
func (s *Server) SetBindDevices(m map[string]string) {
	cloned := cloneBindDevices(m)
	if cloned == nil {
		s.bindDevices.Store(nil)
		return
	}
	s.bindDevices.Store(&bindDeviceMap{m: cloned})
}

// BindDevices returns a copy of the current scope snapshot (nil when
// no leg is device-scoped). Used by the daemon's endpoint fingerprint
// and by tests; the copy keeps the stored map immutable.
func (s *Server) BindDevices() map[string]string {
	p := s.bindDevices.Load()
	if p == nil || len(p.m) == 0 {
		return nil
	}
	return cloneBindDevices(p.m)
}

// listenAddr binds addr through the configured listener factory, or —
// when addr is device-scoped and no factory was injected — through a
// SO_BINDTODEVICE ListenConfig. An injected ListenFunc (tests) always
// wins: it models bind outcomes and must not be bypassed by a real
// socket option. Production never sets ListenFunc, so the VRF scope is
// applied on every production bind of a scoped address.
//
// Every production bind site (Start, reconcileLegsLocked,
// bindListeners/Run, HTTPS cert recovery) goes through here so no leg
// can silently revert to the unscoped bind that #16709 fixes.
//
// The caller owns ln and MUST call recordLegDevice(addr, dev, ifIndex)
// only after the listener's full leg/startup plan succeeds and its socket
// is committed to the server lifecycle. reconcileLegsLocked does this
// after planning and installing the leg; bindListeners does so only
// after its all-or-nothing bind plan succeeds.
// listenAddr itself never records: a bind that succeeds but whose
// plan then fails (HTTPS certificate generation, #7041) is closed by
// reconcileLegsLocked, and recording at bind time would leave the
// retained old leg looking scope-converged at the new device/ifindex.
// listenAddr returns dev and ifIndex so callers record exactly what was
// bound (#16709/#19561).
func (s *Server) listenAddr(addr string) (ln net.Listener, dev string, ifIndex int, err error) {
	return s.listenAddrWithCache(addr, nil)
}

func (s *Server) listenAddrWithCache(addr string, cache map[string]vrfIfIndexProbe) (ln net.Listener, dev string, ifIndex int, err error) {
	dev = s.bindDeviceFor(addr)
	resolveCachedIdx := func(device string) int {
		if probe, ok := cache[device]; ok {
			if probe.err == nil && probe.found && probe.idx > 0 {
				return probe.idx
			}
			return 0
		}
		if idx, found, lerr := s.lookupVRFIfIndex(device); lerr == nil && found && idx > 0 {
			return idx
		}
		return 0
	}
	if dev == "" || s.listenIsCustom() {
		ln, err = s.listen("tcp", addr)
		if err != nil {
			return nil, dev, 0, err
		}
		if dev != "" {
			ifIndex = resolveCachedIdx(dev)
		}
		return ln, dev, ifIndex, nil
	}
	lc := net.ListenConfig{Control: bindToDeviceControlWithIndex(dev, &ifIndex)}
	ln, err = lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, dev, 0, fmt.Errorf("api: bind %q scoped to device %q: %w", addr, dev, err)
	}
	if ifIndex <= 0 {
		ifIndex = resolveCachedIdx(dev)
	}
	return ln, dev, ifIndex, nil
}

// listenIsCustom reports whether a test injected Config.ListenFunc.
// NewServer records the production default separately (customListen)
// so this never compares function values.
func (s *Server) listenIsCustom() bool {
	return s.customListen
}

// bindToDeviceControl sets SO_BINDTODEVICE before bind, mirroring
// pkg/grpcapi's fabric listener and pkg/snmp's socket control. The
// socket error is propagated: a failed BINDTODEVICE is the whole point
// of this control, and swallowing it would recreate the unscoped bind
// under a scoped name.
func bindToDeviceControl(device string) func(string, string, syscall.RawConn) error {
	return bindToDeviceControlWithIndex(device, nil)
}

// bindToDeviceControlWithIndex sets SO_BINDTODEVICE and immediately reads back
// sk->sk_bound_dev_if via getsockopt(SO_BINDTOIFINDEX) on the bound socket FD,
// eliminating any TOCTOU race with a concurrent VRF delete/re-create (#19561).
func bindToDeviceControlWithIndex(device string, boundIfIndex *int) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		var ifIndex int
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, device)
			if sockErr != nil {
				return
			}
			if idx, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX); err == nil && idx > 0 {
				ifIndex = idx
			}
		}); err != nil {
			return fmt.Errorf("api: bind socket to device %q: %w", device, err)
		}
		if sockErr != nil {
			return fmt.Errorf("api: bind socket to device %q: %w", device, sockErr)
		}
		if boundIfIndex != nil && ifIndex > 0 {
			*boundIfIndex = ifIndex
		}
		return nil
	}
}

// defaultLookupDeviceIfIndex resolves a kernel device name to its live ifindex.
// Returns (idx, true, nil) when present, (0, false, nil) when confirmed
// absent, and (0, false, err) on a transient/indeterminate lookup error.
func defaultLookupDeviceIfIndex(device string) (int, bool, error) {
	if device == "" {
		return 0, false, nil
	}
	ifi, err := net.InterfaceByName(device)
	if err != nil {
		if isInterfaceNotFoundErr(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if ifi == nil || ifi.Index <= 0 {
		return 0, false, nil
	}
	return ifi.Index, true, nil
}

func isInterfaceNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, unix.ENODEV) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	return strings.Contains(err.Error(), "no such network interface")
}

func (s *Server) lookupVRFIfIndex(device string) (int, bool, error) {
	if s != nil && s.bindDeviceIfIndexFn != nil {
		return s.bindDeviceIfIndexFn(device)
	}
	return defaultLookupDeviceIfIndex(device)
}

// listenerBoundIfIndex queries sk->sk_bound_dev_if directly from a live
// net.Listener's underlying socket FD via getsockopt(SO_BINDTOIFINDEX).
// Returns 0 when ln does not expose a syscall.RawConn or the socket option
// is unavailable or unbound (#19561).
func listenerBoundIfIndex(ln net.Listener) int {
	sc, ok := ln.(syscall.Conn)
	if !ok {
		return 0
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0
	}
	var ifIndex int
	_ = raw.Control(func(fd uintptr) {
		if idx, gerr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX); gerr == nil && idx > 0 {
			ifIndex = idx
		}
	})
	return ifIndex
}

func isAddrInUseErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, unix.EADDRINUSE) {
		return true
	}
	return strings.Contains(err.Error(), "address already in use")
}

// probeDesiredVRFDevices resolves the live kernel ifindex for each unique VRF
// device referenced by addrs WITHOUT holding lifeMu, so ReconcileHTTPAddrs and
// ReconcileHTTPSAddrs never perform netlink/interface lookups under lifeMu
// (#19561).
func (s *Server) probeDesiredVRFDevices(addrs []string) map[string]vrfIfIndexProbe {
	var cache map[string]vrfIfIndexProbe
	for _, addr := range addrs {
		dev := s.bindDeviceFor(addr)
		if dev == "" {
			continue
		}
		if cache == nil {
			cache = make(map[string]vrfIfIndexProbe)
		}
		if _, seen := cache[dev]; seen {
			continue
		}
		idx, found, err := s.lookupVRFIfIndex(dev)
		cache[dev] = vrfIfIndexProbe{idx: idx, found: found, err: err}
	}
	return cache
}

type vrfIfIndexProbe struct {
	idx   int
	found bool
	err   error
}

// legVRFBindingStale reports whether a SO_BINDTODEVICE-scoped leg recorded at
// recordedIdx no longer matches the probed live VRF device (#19561).
//
//   - Transient/indeterminate errors (or foreign non-VRF occupants) return
//     false so a healthy listener is never bounced on a transient lookup blip.
//   - Positive recordedIdx: stale if the device is confirmed absent or now
//     has a different ifindex.
//   - Zero recordedIdx (unknown bound index): stale only when a real live VRF
//     is observable AND allowZeroStale is set (rebinds once to establish an
//     authoritative index, matching #17686, without breaking bare custom-listen
//     fixtures that never populated legIfIndexes).
func legVRFBindingStale(recordedIdx int, probe vrfIfIndexProbe, allowZeroStale bool) bool {
	if probe.err != nil {
		return false
	}
	if recordedIdx > 0 {
		return !probe.found || probe.idx != recordedIdx
	}
	return allowZeroStale && probe.found && probe.idx > 0
}

// --- live-leg scope bookkeeping -------------------------------------
//
// reconcileLegsLocked adopts a serving leg whose ADDRESS matches the
// desired set (#14983). Address alone is no longer identity once scopes
// exist: a leg bound unscoped (or to a different device, or to a dead
// VRF ifindex after delete+re-create, #19561) at the same address must
// be replaced. legDevices records, per live leg address, the device that
// leg was actually bound with ("" = unscoped), and legIfIndexes records
// the exact kernel ifindex pinned onto that socket. Every bind of a live
// leg goes through listenAddr with lifeMu held, so plain map access under
// lifeMu is safe; entries for retired addresses are pruned when a leg set
// is replaced.

// recordLegDevice records the bound scope and VRF ifindex for a committed
// listener. Start, reconcile, and certificate recovery call it after the
// leg has been installed; Run calls it only after bindListeners has
// completed its all-or-nothing startup bind plan. A bind whose plan failed
// never records, so a retained old leg keeps its old recorded scope and
// ifindex and the change stays retry debt (#17812/#19561).
func (s *Server) recordLegDevice(addr, dev string, ifIndex int) {
	if s.legDevices == nil {
		s.legDevices = make(map[string]string)
	}
	s.legDevices[addr] = dev
	if s.legIfIndexes == nil {
		s.legIfIndexes = make(map[string]int)
	}
	if dev == "" {
		delete(s.legIfIndexes, addr)
	} else {
		s.legIfIndexes[addr] = ifIndex
	}
}

// legDeviceLocked returns the device the live leg at addr was bound
// with. Caller holds lifeMu.
func (s *Server) legDeviceLocked(addr string) string {
	return s.legDevices[addr]
}

// legIfIndexLocked returns the kernel ifindex recorded for the live leg at
// addr (0 when unscoped or unknown). Caller holds lifeMu.
func (s *Server) legIfIndexLocked(addr string) int {
	return s.legIfIndexes[addr]
}

// legScopeMatchesLocked reports whether the live leg at addr is already bound
// to wantDev AND (when wantDev != "") its recorded VRF ifindex still matches
// the live kernel device (#16709/#19561). When recordedIdx == 0 on a live
// socket exposing syscall.Conn, it first backfills the exact sk_bound_dev_if
// via getsockopt(SO_BINDTOIFINDEX) so a healthy socket avoids a needless
// rebind. Caller holds lifeMu.
func (s *Server) legScopeMatchesLocked(leg *listenerLeg, addr, wantDev string, cache map[string]vrfIfIndexProbe) bool {
	if s.legDeviceLocked(addr) != wantDev {
		return false
	}
	if wantDev == "" {
		return true
	}
	recordedIdx := s.legIfIndexLocked(addr)
	if recordedIdx == 0 && leg != nil && leg.ln != nil {
		if idx := listenerBoundIfIndex(leg.ln); idx > 0 {
			if s.legIfIndexes == nil {
				s.legIfIndexes = make(map[string]int)
			}
			s.legIfIndexes[addr] = idx
			recordedIdx = idx
		}
	}
	probe, ok := cache[wantDev]
	if !ok {
		idx, found, err := s.lookupVRFIfIndex(wantDev)
		probe = vrfIfIndexProbe{idx: idx, found: found, err: err}
		if cache != nil {
			cache[wantDev] = probe
		}
	}
	allowZero := !s.listenIsCustom() || s.legIfIndexes != nil
	return !legVRFBindingStale(recordedIdx, probe, allowZero)
}

// pruneAllLegDevicesLocked rebuilds legDevices and legIfIndexes from every
// leg currently installed across both HTTP and HTTPS planes. Caller holds
// lifeMu (#16709/#19561).
func (s *Server) pruneAllLegDevicesLocked() {
	serving := make([]string, 0, len(s.httpLegs)+len(s.httpsLegs))
	for _, leg := range s.httpLegs {
		if leg != nil && leg.srv != nil {
			serving = append(serving, leg.srv.Addr)
		}
	}
	for _, leg := range s.httpsLegs {
		if leg != nil && leg.srv != nil {
			serving = append(serving, leg.srv.Addr)
		}
	}
	s.pruneLegDevicesLocked(serving)
}

// pruneLegDevicesLocked rebuilds the scope and ifindex records from the legs
// now installed: retained legs keep their recorded scope/ifindex, replaced
// legs were re-recorded by their bind, and retired addresses drop out.
// Caller holds lifeMu after installing a new leg set.
func (s *Server) pruneLegDevicesLocked(serving []string) {
	if len(s.legDevices) == 0 && len(s.legIfIndexes) == 0 {
		return
	}
	liveDev := make(map[string]string, len(serving))
	var liveIdx map[string]int
	if s.legIfIndexes != nil {
		liveIdx = make(map[string]int, len(serving))
	}
	for _, addr := range serving {
		liveDev[addr] = s.legDevices[addr]
		if liveIdx != nil {
			if idx, ok := s.legIfIndexes[addr]; ok {
				liveIdx[addr] = idx
			}
		}
	}
	s.legDevices = liveDev
	s.legIfIndexes = liveIdx
}

type scopedLegRecord struct {
	addr        string
	dev         string
	recordedIdx int
	isTLS       bool
}

// staleVRFLegRecords snapshots all live device-scoped legs under lifeMu,
// releases lifeMu, probes each unique VRF device once, and returns the subset
// whose recorded ifindex is stale (#19561). Unscoped legs (dev == "") do zero
// syscalls and are never reported stale.
func (s *Server) staleVRFLegRecords() []scopedLegRecord {
	if s == nil {
		return nil
	}
	s.lifeMu.Lock()
	if len(s.legDevices) == 0 {
		s.lifeMu.Unlock()
		return nil
	}
	allowZero := !s.listenIsCustom() || s.legIfIndexes != nil
	var scoped []scopedLegRecord
	for _, leg := range s.httpLegs {
		if !leg.serving() {
			continue
		}
		if dev := s.legDevices[leg.srv.Addr]; dev != "" {
			recordedIdx := s.legIfIndexes[leg.srv.Addr]
			if recordedIdx == 0 {
				if idx := listenerBoundIfIndex(leg.ln); idx > 0 {
					if s.legIfIndexes == nil {
						s.legIfIndexes = make(map[string]int)
					}
					s.legIfIndexes[leg.srv.Addr] = idx
					recordedIdx = idx
				}
			}
			scoped = append(scoped, scopedLegRecord{
				addr:        leg.srv.Addr,
				dev:         dev,
				recordedIdx: recordedIdx,
			})
		}
	}
	for _, leg := range s.httpsLegs {
		if !leg.serving() {
			continue
		}
		if dev := s.legDevices[leg.srv.Addr]; dev != "" {
			recordedIdx := s.legIfIndexes[leg.srv.Addr]
			if recordedIdx == 0 {
				if idx := listenerBoundIfIndex(leg.ln); idx > 0 {
					if s.legIfIndexes == nil {
						s.legIfIndexes = make(map[string]int)
					}
					s.legIfIndexes[leg.srv.Addr] = idx
					recordedIdx = idx
				}
			}
			scoped = append(scoped, scopedLegRecord{
				addr:        leg.srv.Addr,
				dev:         dev,
				recordedIdx: recordedIdx,
				isTLS:       true,
			})
		}
	}
	s.lifeMu.Unlock()
	if len(scoped) == 0 {
		return nil
	}
	cache := make(map[string]vrfIfIndexProbe, len(scoped))
	var stale []scopedLegRecord
	for _, rec := range scoped {
		probe, ok := cache[rec.dev]
		if !ok {
			idx, found, err := s.lookupVRFIfIndex(rec.dev)
			probe = vrfIfIndexProbe{idx: idx, found: found, err: err}
			cache[rec.dev] = probe
		}
		if legVRFBindingStale(rec.recordedIdx, probe, allowZero) {
			stale = append(stale, rec)
		}
	}
	return stale
}

// StaleVRFLegs returns the requested bind addresses (leg.srv.Addr) of serving
// HTTP and HTTPS legs whose SO_BINDTODEVICE VRF ifindex no longer matches the
// live kernel VRF device (#19561). Unscoped legs are never returned.
func (s *Server) StaleVRFLegs() (httpAddrs, httpsAddrs []string) {
	for _, rec := range s.staleVRFLegRecords() {
		if rec.isTLS {
			httpsAddrs = append(httpsAddrs, rec.addr)
		} else {
			httpAddrs = append(httpAddrs, rec.addr)
		}
	}
	return httpAddrs, httpsAddrs
}

// StaleVRFDevices returns the sorted unique VRF device names that currently
// have at least one serving leg bound to a stale kernel ifindex (#19561).
func (s *Server) StaleVRFDevices() []string {
	stale := s.staleVRFLegRecords()
	if len(stale) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(stale))
	out := make([]string, 0, len(stale))
	for _, rec := range stale {
		if _, dup := seen[rec.dev]; dup {
			continue
		}
		seen[rec.dev] = struct{}{}
		out = append(out, rec.dev)
	}
	sort.Strings(out)
	return out
}

// HasStaleVRFBinding reports whether any serving leg scoped to device (or any
// VRF device when device == "") has a stale kernel ifindex (#19561).
func (s *Server) HasStaleVRFBinding(device string) bool {
	for _, rec := range s.staleVRFLegRecords() {
		if device == "" || rec.dev == device {
			return true
		}
	}
	return false
}
