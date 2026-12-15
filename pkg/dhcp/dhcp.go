// Package dhcp implements DHCPv4 and DHCPv6 clients for obtaining
// addresses on firewall interfaces configured with "family inet { dhcp; }"
// or "family inet6 { dhcpv6; }".
package dhcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/vishvananda/netlink"
)

// AddressFamily selects DHCPv4 or DHCPv6.
type AddressFamily int

const (
	AFInet  AddressFamily = 4
	AFInet6 AddressFamily = 6
)

// dhcpExchangeMode selects which RFC exchange a renewal cycle step runs.
// The pre-#2994 client ran a full DISCOVER/Rapid-Solicit (exchangeAcquire)
// at every T1/T2; the fix sends a true unicast RENEW at T1 and a broadcast
// REBIND at T2, falling back to full acquisition after T2 failure or expiry.
type dhcpExchangeMode int

const (
	exchangeAcquire dhcpExchangeMode = iota // DHCPv4 DISCOVER / DHCPv6 SOLICIT
	exchangeRenew                           // T1: unicast REQUEST(RENEW) / RENEW
	exchangeRebind                          // T2: broadcast REQUEST(REBIND) / REBIND
	exchangeRequest                         // RFC 8415 §18.2.10.1 REQUEST after NoBinding
)

func (mode dhcpExchangeMode) String() string {
	switch mode {
	case exchangeRenew:
		return "renew"
	case exchangeRebind:
		return "rebind"
	case exchangeRequest:
		return "request"
	default:
		return "acquire"
	}
}

type clientKey struct {
	iface  string
	family AddressFamily
}

type dhcpClient struct {
	cancel context.CancelFunc
	done   chan struct{}
	// fingerprint is the client's config identity (options/DUID type)
	// captured at Start time. Reconcile compares it against the
	// fingerprint of the newly committed config to decide whether the
	// client must be restarted. It NEVER includes lease or address
	// state — see Reconcile.
	fingerprint string
}

// DHCPv4Options holds client behavior options for DHCPv4.
type DHCPv4Options struct {
	LeaseTime              int  // requested lease time in seconds (0 = server default)
	RetransmissionAttempt  int  // max retransmission attempts (0 = unlimited)
	RetransmissionInterval int  // base interval in seconds between retransmissions (0 = 1s default)
	ForceDiscover          bool // renew/rebind via full DISCOVER (DORA) instead of RENEWING/REBINDING REQUEST (#15692)
}

// DHCPv6Options holds client behavior options for DHCPv6.
type DHCPv6Options struct {
	Stateless bool // true = send Information-Request only (no IA_NA/IA_PD)
	// UpdateDNS retired (#1715): the DHCP client no longer writes
	// /etc/resolv.conf. The daemon's reconcileDNS always merges
	// DHCP-learned servers (from Leases()) with static config regardless
	// of any per-client flag, so the box is never resolver-less.
	IATypes    []string // "ia-na", "ia-pd" — which IA types to request
	PDPrefLen  int      // preferred prefix length hint for IA_PD (0 = no hint)
	PDSubLen   int      // sub-prefix length for deriving /64s (0 = not set)
	ReqOptions []string // additional options to request: "dns-server", "domain-name"
	RAIface    string   // interface to update with RA prefix from delegated prefix
	// PinnedPrefixes are this client's scoped IA_PD exception pins
	// (#12533), masked IPv6 prefixes from
	// `prefix-delegating pinned-prefix`. Only delegations covered by a
	// pin bypass the #10856 class/overlap refusals, and only here.
	PinnedPrefixes []string
}

// DelegatedPrefix holds a prefix received via DHCPv6 Prefix Delegation.
// PreferredLifetime/ValidLifetime are the lifetimes granted at Obtained;
// the remaining lifetimes decay from Obtained (#14598).
type DelegatedPrefix struct {
	Interface         string
	Prefix            netip.Prefix
	PreferredLifetime time.Duration
	ValidLifetime     time.Duration
	Obtained          time.Time
	// RenewAt / RebindAt are the IA_PD T1/T2 from the granting IA_PD
	// option (#16553, RFC 8415 §18.2.4: earliest T1/T2 across IAs
	// drives Renew/Rebind). Zero = server supplied none for this IA.
	RenewAt  time.Duration
	RebindAt time.Duration
	// Pinned records that this delegation was accepted ONLY because an
	// operator pin on its client covers it (#12533). Separate from any
	// other provenance: it travels through reconcile into RA emission
	// so the sink can re-check the same scoped exception instead of
	// re-refusing (or blanket-allowing) the prefix.
	Pinned bool
}

// ParsePinnedPrefixes12533 parses masked IPv6 pin strings into prefixes,
// dropping unparseable/non-IPv6 entries. Shared by the decoder and the
// daemon's RA stamping so both enforce identical pin sets.
func ParsePinnedPrefixes12533(in []string) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, raw := range in {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() {
			continue
		}
		out = append(out, p.Masked())
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// infiniteLifetime is the RFC 8415 0xFFFFFFFF-second sentinel as decoded
// by the dhcpv6 library (a whole-second duration); treat durations >=
// this as infinite (never expires, never decays). It must be the wire
// value itself: the previous 1<<62 threshold sat ABOVE the decoded
// wire value, so infinite grants were treated as finite (~136 years),
// decayed, and given a finite ExpiresAt (#15224, A39-08).
const infiniteLifetime = time.Duration(math.MaxUint32) * time.Second

const (
	// maxDeprecatedPDValidLifetime bounds the Valid Lifetime of a withdrawn or
	// replaced DHCPv6-PD prefix advertised with PreferredLifetime=0 per
	// RFC 7084 L-13, RFC 4862 §5.5.3(e), and RFC 9096 §3.5 (#19266).
	maxDeprecatedPDValidLifetime = 2 * time.Hour

	// maxDeprecatedPDsPerIface caps retained deprecated prefixes per WAN
	// interface so rapid upstream prefix churn cannot grow memory unboundedly.
	maxDeprecatedPDsPerIface = 32
)

// dhcpTimeNow is the clock for PD lifetime expiry and deprecation windows;
// a package var so tests can advance time deterministically without sleeping.
var dhcpTimeNow = time.Now

// deprecatedPD holds a withdrawn, refused, or replaced delegated prefix
// retained for bounded PreferredLifetime=0 RA advertisement (#19266).
// Capturing raIface and subPrefLen at departure ensures deprecation targets
// the downstream interface that originally advertised the prefix.
type deprecatedPD struct {
	dp         DelegatedPrefix
	raIface    string
	subPrefLen int
}

// ExpiresAt returns Obtained+ValidLifetime, or zero if infinite/unknown.
func (dp DelegatedPrefix) ExpiresAt() time.Time {
	if dp.Obtained.IsZero() || dp.ValidLifetime <= 0 || dp.ValidLifetime >= infiniteLifetime {
		return time.Time{}
	}
	return dp.Obtained.Add(dp.ValidLifetime)
}

// PreferredExpiresAt returns Obtained+PreferredLifetime, or zero if the
// preferred lifetime is infinite, zero (deprecated), or unknown.
func (dp DelegatedPrefix) PreferredExpiresAt() time.Time {
	if dp.Obtained.IsZero() || dp.PreferredLifetime <= 0 || dp.PreferredLifetime >= infiniteLifetime {
		return time.Time{}
	}
	return dp.Obtained.Add(dp.PreferredLifetime)
}

// Expired reports whether the valid lifetime has elapsed at now.
// Prefixes with zero Obtained (test-seeded, no clock) never expire here.
func (dp DelegatedPrefix) Expired(now time.Time) bool {
	exp := dp.ExpiresAt()
	return !exp.IsZero() && !now.Before(exp)
}

// RemainingLifetimes returns decayed preferred/valid lifetimes at now
// (RFC 8415 Sec.18.2.10.1, RFC 9096 L-15: advertised lifetimes MUST NOT
// exceed remaining). A granted preferred of 0 stays 0 (deprecated,
// #14606); expired valid yields 0. Infinite lifetimes are returned as-is.
func (dp DelegatedPrefix) RemainingLifetimes(now time.Time) (pref, valid time.Duration) {
	pref, valid = dp.PreferredLifetime, dp.ValidLifetime
	if dp.Obtained.IsZero() {
		return pref, valid
	}
	elapsed := now.Sub(dp.Obtained)
	if elapsed < 0 {
		elapsed = 0
	}
	// Wire lifetimes are whole seconds; decay at that granularity so a
	// prefix observed in its grant second advertises its full grant.
	elapsed = elapsed / time.Second * time.Second
	if valid < infiniteLifetime {
		valid -= elapsed
		if valid < 0 {
			valid = 0
		}
	}
	if pref != 0 && pref < infiniteLifetime {
		pref -= elapsed
		if pref < 0 {
			pref = 0
		}
	}
	if valid > 0 && pref > valid && pref < infiniteLifetime {
		pref = valid
	}
	return pref, valid
}

// KernelAddrLifetimes returns the remaining kernel valid/preferred lifetimes
// in seconds for a PD-derived LAN interface address at now (#19359, mirroring
// kernelAddrLifetimes for IA_NA in #15071). Returns (0, 0) when ValidLifetime
// is 0 (unknown/test-seeded -> omit IFA_CACHEINFO) or already expired, and
// 0xffffffff for RFC 8415 infinite lifetimes.
func (dp DelegatedPrefix) KernelAddrLifetimes(now time.Time) (valid, pref uint32) {
	if dp.ValidLifetime <= 0 {
		return 0, 0
	}
	p, v := dp.RemainingLifetimes(now)
	if v <= 0 {
		return 0, 0
	}
	if v >= infiniteLifetime {
		valid = math.MaxUint32
	} else {
		secs := v / time.Second
		if secs <= 0 {
			secs = 1
		}
		valid = uint32(secs)
	}
	if p >= infiniteLifetime {
		pref = math.MaxUint32
	} else if p > 0 {
		pref = uint32(p / time.Second)
	}
	if pref > valid {
		pref = valid
	}
	return valid, pref
}

// pruneExpiredDelegatedLocked drops expired PDs from m.delegatedPDs.
// Caller holds m.mu. Returns true if any entry was removed.
func (m *Manager) pruneExpiredDelegatedLocked(now time.Time) bool {
	changed := false
	for iface, pds := range m.delegatedPDs {
		kept := make([]DelegatedPrefix, 0, len(pds))
		for _, dp := range pds {
			if dp.Expired(now) {
				changed = true
				continue
			}
			kept = append(kept, dp)
		}
		if len(kept) == 0 {
			if len(pds) > 0 {
				delete(m.delegatedPDs, iface)
			}
		} else {
			m.delegatedPDs[iface] = kept
		}
	}
	return changed
}

// pruneExpiredDeprecatedForIfaceLocked drops expired deprecated PDs for one
// interface. Caller holds m.mu. Returns true if any entry was removed.
func (m *Manager) pruneExpiredDeprecatedForIfaceLocked(iface string, now time.Time) bool {
	deps := m.deprecatedPDs[iface]
	if len(deps) == 0 {
		return false
	}
	kept := make([]deprecatedPD, 0, len(deps))
	changed := false
	for _, entry := range deps {
		if entry.dp.Expired(now) {
			changed = true
			continue
		}
		kept = append(kept, entry)
	}
	if !changed {
		return false
	}
	if len(kept) == 0 {
		delete(m.deprecatedPDs, iface)
	} else {
		m.deprecatedPDs[iface] = kept
	}
	return true
}

// pruneExpiredDeprecatedLocked drops expired deprecated PDs across all
// interfaces. Caller holds m.mu. Returns true if any entry was removed.
func (m *Manager) pruneExpiredDeprecatedLocked(now time.Time) bool {
	changed := false
	for iface := range m.deprecatedPDs {
		if m.pruneExpiredDeprecatedForIfaceLocked(iface, now) {
			changed = true
		}
	}
	return changed
}

// clearDeprecatedForLiveLocked removes any deprecated entry for iface whose
// prefix is now live again (re-delegation un-deprecates immediately, #19266).
// Caller holds m.mu. Returns true if any entry was removed.
func (m *Manager) clearDeprecatedForLiveLocked(iface string, live []DelegatedPrefix) bool {
	deps := m.deprecatedPDs[iface]
	if len(deps) == 0 || len(live) == 0 {
		return false
	}
	liveSet := make(map[netip.Prefix]struct{}, len(live))
	for _, p := range live {
		if p.Prefix.IsValid() {
			liveSet[p.Prefix.Masked()] = struct{}{}
		}
	}
	kept := make([]deprecatedPD, 0, len(deps))
	changed := false
	for _, entry := range deps {
		if _, back := liveSet[entry.dp.Prefix.Masked()]; back {
			changed = true
			continue
		}
		kept = append(kept, entry)
	}
	if !changed {
		return false
	}
	if len(kept) == 0 {
		delete(m.deprecatedPDs, iface)
	} else {
		m.deprecatedPDs[iface] = kept
	}
	return true
}

// recordDeprecatedPDsLocked retains prematurely departed delegated prefixes
// with PreferredLifetime=0 and ValidLifetime clamped to min(remaining, 2h)
// per RFC 7084 L-13 / RFC 9096 §3.5 (#19266). Already-expired prefixes and
// prefixes without an RA target are skipped. Returns true if m.deprecatedPDs
// changed. Caller holds m.mu.
func (m *Manager) recordDeprecatedPDsLocked(iface string, departed []DelegatedPrefix, now time.Time) bool {
	changed := m.pruneExpiredDeprecatedForIfaceLocked(iface, now)
	if len(departed) == 0 {
		return changed
	}
	opts := m.v6RAOptsLocked(iface)
	if opts == nil || opts.RAIface == "" {
		return changed
	}
	if m.deprecatedPDs == nil {
		m.deprecatedPDs = make(map[string][]deprecatedPD)
	}
	deps := m.deprecatedPDs[iface]
	for _, old := range departed {
		if !old.Prefix.IsValid() {
			continue
		}
		var depValid time.Duration
		if exp := old.ExpiresAt(); !exp.IsZero() {
			// Truncate exact remaining time down to whole seconds so
			// now.Add(depValid) never overshoots old.ExpiresAt() (RFC 9096 L-15).
			remValid := exp.Sub(now)
			if remValid <= 0 {
				continue // naturally expired; hosts already timed it out
			}
			depValid = min(remValid, maxDeprecatedPDValidLifetime)
		} else if old.ValidLifetime > 0 {
			depValid = min(old.ValidLifetime, maxDeprecatedPDValidLifetime)
		} else {
			depValid = maxDeprecatedPDValidLifetime
		}
		depValid = depValid / time.Second * time.Second
		if depValid <= 0 {
			continue
		}
		masked := old.Prefix.Masked()
		entry := deprecatedPD{
			dp: DelegatedPrefix{
				Interface:         iface,
				Prefix:            masked,
				PreferredLifetime: 0,
				ValidLifetime:     depValid,
				Obtained:          now,
				Pinned:            old.Pinned,
			},
			raIface:    opts.RAIface,
			subPrefLen: opts.PDSubLen,
		}
		newExp := entry.dp.ExpiresAt()
		updated := false
		for i := range deps {
			if deps[i].dp.Prefix == masked && deps[i].raIface == opts.RAIface && deps[i].subPrefLen == opts.PDSubLen {
				// Never extend an existing deprecation window on repeated
				// withdrawals, and preserve Pinned if either record was pinned.
				pinned := deps[i].dp.Pinned || entry.dp.Pinned
				if oldExp := deps[i].dp.ExpiresAt(); oldExp.IsZero() || (!newExp.IsZero() && newExp.Before(oldExp)) {
					entry.dp.Pinned = pinned
					deps[i] = entry
					changed = true
				} else if pinned && !deps[i].dp.Pinned {
					deps[i].dp.Pinned = true
					changed = true
				}
				updated = true
				break
			}
		}
		if !updated {
			deps = append(deps, entry)
			changed = true
		}
	}
	for len(deps) > maxDeprecatedPDsPerIface {
		// Evict the earliest-expiring entry so memory stays bounded.
		evictIdx := 0
		evictExp := deps[0].dp.ExpiresAt()
		for i := 1; i < len(deps); i++ {
			exp := deps[i].dp.ExpiresAt()
			if evictExp.IsZero() || (!exp.IsZero() && exp.Before(evictExp)) {
				evictIdx = i
				evictExp = exp
			}
		}
		deps = append(deps[:evictIdx], deps[evictIdx+1:]...)
		changed = true
	}
	if len(deps) == 0 {
		delete(m.deprecatedPDs, iface)
	} else {
		m.deprecatedPDs[iface] = deps
	}
	return changed
}

// reconcileDeprecatedPDsLocked un-deprecates any prefix in livePDs and records
// any non-expired prefix in oldPDs that departed from livePDs (#19266).
// Returns true if m.deprecatedPDs changed. Caller holds m.mu.
func (m *Manager) reconcileDeprecatedPDsLocked(iface string, oldPDs, livePDs []DelegatedPrefix, now time.Time) bool {
	changed := m.pruneExpiredDeprecatedForIfaceLocked(iface, now)
	if len(livePDs) > 0 {
		if m.clearDeprecatedForLiveLocked(iface, livePDs) {
			changed = true
		}
	}
	if len(oldPDs) == 0 {
		return changed
	}
	liveSet := make(map[netip.Prefix]struct{}, len(livePDs))
	for _, p := range livePDs {
		if p.Prefix.IsValid() {
			liveSet[p.Prefix.Masked()] = struct{}{}
		}
	}
	var departed []DelegatedPrefix
	for _, old := range oldPDs {
		if !old.Prefix.IsValid() {
			continue
		}
		if _, stillLive := liveSet[old.Prefix.Masked()]; stillLive {
			continue
		}
		departed = append(departed, old)
	}
	if len(departed) > 0 {
		if m.recordDeprecatedPDsLocked(iface, departed, now) {
			changed = true
		}
	}
	return changed
}

// allExpiringPDsForWake returns pds plus any retained deprecated PDs on iface
// so waitForIPv6TimerOrRAWithPD wakes at deprecated-prefix expiry as well as
// live-prefix expiry (#19266). Avoids allocating when no deprecated PDs exist.
func (m *Manager) allExpiringPDsForWake(iface string, pds []DelegatedPrefix) []DelegatedPrefix {
	m.mu.Lock()
	deps := m.deprecatedPDs[iface]
	if len(deps) == 0 {
		m.mu.Unlock()
		return pds
	}
	out := make([]DelegatedPrefix, 0, len(pds)+len(deps))
	out = append(out, pds...)
	for _, entry := range deps {
		out = append(out, entry.dp)
	}
	m.mu.Unlock()
	return out
}

// pruneDelegatedFor prunes expired PDs (live and deprecated) for one interface,
// updating the caller's committed slice. Returns the live slice and whether
// pruning removed anything (recompile already scheduled on removal).
func (m *Manager) pruneDelegatedFor(iface string, committed []DelegatedPrefix, now time.Time) ([]DelegatedPrefix, bool) {
	m.mu.Lock()
	stored, ok := m.delegatedPDs[iface]
	var src []DelegatedPrefix
	if ok {
		src = stored
	} else {
		src = committed
	}
	kept := make([]DelegatedPrefix, 0, len(src))
	changed := false
	for _, dp := range src {
		if dp.Expired(now) {
			changed = true
			continue
		}
		kept = append(kept, dp)
	}
	if changed {
		if len(kept) == 0 {
			delete(m.delegatedPDs, iface)
		} else {
			m.delegatedPDs[iface] = kept
		}
	}
	depChanged := m.pruneExpiredDeprecatedForIfaceLocked(iface, now)
	m.mu.Unlock()
	if changed || depChanged {
		m.scheduleRecompile()
		return kept, true
	}
	if ok {
		return stored, false
	}
	return committed, false
}

// Manager manages DHCP clients for multiple interfaces.
type Manager struct {
	mu            sync.Mutex
	clients       map[clientKey]*dhcpClient
	leases        map[clientKey]*Lease
	delegatedPDs  map[string][]DelegatedPrefix // interface name -> delegated prefixes
	deprecatedPDs map[string][]deprecatedPD    // interface name -> withdrawn/replaced PDs retained for PreferredLifetime=0 RA (#19266)
	duids         map[string]dhcpv6.DUID       // interface name -> cached DUID
	duidTypes     map[string]string            // interface name -> "duid-ll" or "duid-llt"
	v4opts        map[string]*DHCPv4Options    // interface name -> DHCPv4 options
	v6opts        map[string]*DHCPv6Options    // interface name -> DHCPv6 options
	// adoptedV6RAOpts holds DHCPv6 RA/PD metadata (RAIface, PDSubLen,
	// PinnedPrefixes) staged by AdoptPersistedLeases before Reconcile runs
	// (#18989), so buildRAConfigs -> DelegatedPrefixesForRA/PinnedPrefixesForRA
	// sees re-adopted IA_PD prefixes during the initial boot apply without
	// overloading m.v6opts (which remains Reconcile/Start's desired-client
	// membership signal). Cleared once Reconcile populates m.v6opts.
	adoptedV6RAOpts map[string]*DHCPv6Options
	onAddressChange func()
	// onUnchangedLease is the debt-gated escape hatch for a content-identical
	// successful renewal. Set before Start; copied under mu, invoked outside it
	// but on the committing client goroutine — it must not block (#16559).
	onUnchangedLease func()
	// onGatewayChange fires whenever the gateway-relevant lease state
	// of any interface changes (#1844): a lease committed with a
	// new/changed gateway, a first lease acquired, or a lease record
	// removed on client termination. Immutable after New (a setter on
	// a live manager would be a data race — client goroutines read
	// this outside m.mu) and ALWAYS fired outside m.mu, so the
	// consumer (the ipmon engine's NotifyNextHopChange, whose resolver
	// calls back into LeaseFor under Engine.mu → dhcp.mu) can never
	// deadlock against us. Bounded-blocking: the hook may wait on
	// Engine.mu held across an overlay build.
	onGatewayChange func()
	nlHandle        *netlink.Handle
	recompileTimer  *time.Timer
	// quiesced latches the #6788 shutdown quiesce: once set, scheduleRecompile
	// arms nothing and an already-elapsed timer's callback returns without
	// dispatching. Guarded by mu.
	quiesced bool
	// resetFenced latches the #19263 factory-reset fence: while true, Start /
	// Renew / Reconcile / AdoptPersistedLeases refuse to start clients or
	// adopt leases, scheduleRecompile arms nothing, and client teardown skips
	// kernel address removal so a DHCP management session remains reachable
	// for the RPC response or failure recovery. Guarded by mu.
	resetFenced bool
	// persistMu serializes durable disk writes (persistLease, saveDUID,
	// deletePersistedLease via RLock) against FenceForReset / UnfenceForReset
	// (Lock) so in-flight writes drain before wipeConfigDir runs and no post-
	// wipe write can recreate erased lease or DUID files (#19263). Never
	// nested with mu.
	persistMu     sync.RWMutex
	persistFenced bool
	// adoptedOnce latches the one-shot boot re-adoption (#16566):
	// AdoptPersistedLeases runs on every apply via reconcileDHCPClients,
	// but only the first pass may install persisted leases — a later
	// pass must never resurrect a lease the live client has since
	// abandoned (expiry/NAK). Guarded by mu.
	adoptedOnce bool
	// recompileWG tracks an in-flight recompile callback so Quiesce can JOIN
	// one that started before the latch. Add(1) happens under mu in
	// scheduleRecompile (so it cannot race the latch), Done in the timer func.
	// RenewalBindingStats counters count replies that pass transaction/client
	// identity checks but fail a later acceptance gate: the server-identity
	// check (granting-server mismatch in RENEWING/RENEW, or a missing
	// server identity in any mode), and — v6 only — the #14997 REBIND
	// content gate (a destructive Reply from a non-granting server).
	renewV4ServerIdentityRejects atomic.Uint64
	renewV6ServerIdentityRejects atomic.Uint64
	renewV6TeardownRejects       atomic.Uint64
	recompileWG                  sync.WaitGroup
	stateDir                     string
	// protectedPDOverlaps is the configured-prefix set an IA_PD delegation
	// must not overlap (#10856): every configured interface, RA, and NAT64
	// IPv6 prefix, installed by the daemon on each apply. Guarded by mu; the
	// decode path snapshots it (protectedIPv6Prefixes) so client goroutines
	// never iterate a slice the daemon may be replacing. nil = no configured
	// prefixes (or a standalone Manager), which refuses nothing on overlap —
	// the class policy still applies.
	protectedPDOverlaps []netip.Prefix
	// protectedV4Overlaps is the IPv4 analogue (#14728): every statically
	// configured IPv4 interface prefix, installed by the daemon on each
	// apply. A DHCPv4 lease whose connected prefix overlaps it is refused
	// in leaseFromACKv4WithProtected. Same guarding/snapshot discipline
	// as protectedPDOverlaps; nil refuses nothing on overlap.
	protectedV4Overlaps []netip.Prefix

	// runClientForTest replaces the per-family run goroutine body in
	// tests so reconcile/registry behavior can be exercised without
	// real DHCP traffic. nil in production.
	runClientForTest func(ctx context.Context, ifaceName string, af AddressFamily)

	// Renewal seams (#2994). When non-nil they replace the real wire
	// exchange / the renewal wait so the run-loop state machine (the
	// DISCOVER→RENEW→REBIND→re-acquire transitions) is unit-testable
	// without sockets or the 30 s T1 clamp. nil in production.
	doV4ExchangeForTest func(ctx context.Context, ifaceName string, mode dhcpExchangeMode, prev *Lease) (*Lease, error)
	doV6ExchangeForTest func(ctx context.Context, ifaceName string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error)
	afterForTest        func(d time.Duration) <-chan time.Time
	// nowForTest overrides wall-clock reads in renewal scheduling so unit
	// tests can pin elapsed-age and clock-skew calculations deterministically
	// (#19283). nil in production.
	nowForTest func() time.Time
	// applyAddressForTest observes or fails address installation without a live
	// netlink handle (#19758). nil in production.
	applyAddressForTest func(ifaceName string, lease *Lease) error
	// removeAddressForTest observes address removal without a live netlink
	// handle. nil in production.
	removeAddressForTest func(ifaceName string, lease *Lease)
	// removeAddressResultForTest overrides removeAddress with a typed outcome
	// and error without a live netlink handle (#19887). nil in production.
	removeAddressResultForTest func(ifaceName string, lease *Lease) (addrRemoveOutcome, error)
	// waitLinkLocalForTest replaces the DHCPv6 link-local wait so the v6
	// run loop is drivable without a real interface. nil in production.
	waitLinkLocalForTest func(ctx context.Context, ifaceName string, timeout time.Duration) error
	// routerAdvertisementsForTest replaces live RS/RA I/O in router
	// discovery tests. nil in production.
	routerAdvertisementsForTest func(ctx context.Context, ifaceName string) []observedRouter
	raAfterForTest              func(time.Duration) <-chan time.Time
	// kernelHasAddressForTest replaces the netlink AddrList check in
	// lease re-adoption (#16566). nil in production.
	kernelHasAddressForTest func(ifaceName string, lease *Lease) bool
}

// RenewalBindingStats reports renewal replies that were ignored because
// their server identity was missing or, in RENEWING/RENEW, did not match
// the committed lease binding, plus DHCPv6 REBIND Replies rejected
// because a non-granting server sent lease/delegation teardown content
// (#14997) or replaced a held binding element by omission (#16423).
// REBINDING replies from any server that merely extend the
// binding are accepted (#14600) and do not increment these counters.
type RenewalBindingStats struct {
	DHCPv4ServerIdentityRejects uint64
	DHCPv6ServerIdentityRejects uint64
	DHCPv6TeardownRejects       uint64
}

// RenewalBindingStats returns a snapshot of the renewal-rejection
// counters.
func (m *Manager) RenewalBindingStats() RenewalBindingStats {
	return RenewalBindingStats{
		DHCPv4ServerIdentityRejects: m.renewV4ServerIdentityRejects.Load(),
		DHCPv6ServerIdentityRejects: m.renewV6ServerIdentityRejects.Load(),
		DHCPv6TeardownRejects:       m.renewV6TeardownRejects.Load(),
	}
}

// New creates a DHCP manager. stateDir is where DUID files are persisted.
// The onAddressChange callback is called (debounced by 2 seconds) when a
// lease changes an interface address. The onGatewayChange callback (#1844,
// may be nil) fires — undebounced, outside m.mu — whenever gateway-relevant
// lease state changes: first lease, gateway delta on commit, or lease
// record removal on client termination; see the Manager field doc.
func New(stateDir string, onAddressChange, onGatewayChange func()) (*Manager, error) {
	nlh, err := netlink.NewHandle()
	if err != nil {
		return nil, fmt.Errorf("netlink handle: %w", err)
	}
	return &Manager{
		clients:         make(map[clientKey]*dhcpClient),
		leases:          make(map[clientKey]*Lease),
		delegatedPDs:    make(map[string][]DelegatedPrefix),
		deprecatedPDs:   make(map[string][]deprecatedPD),
		duids:           make(map[string]dhcpv6.DUID),
		duidTypes:       make(map[string]string),
		v4opts:          make(map[string]*DHCPv4Options),
		v6opts:          make(map[string]*DHCPv6Options),
		onAddressChange: onAddressChange,
		onGatewayChange: onGatewayChange,
		nlHandle:        nlh,
		stateDir:        stateDir,
	}, nil
}

// fireGatewayChange invokes the optional gateway-change hook. Callers
// must NOT hold m.mu (the hook's consumer takes Engine.mu and its
// resolver re-enters LeaseFor — firing under m.mu would invert the
// one-way Engine.mu → dhcp.mu lock order).
func (m *Manager) fireGatewayChange() {
	if m.onGatewayChange != nil {
		m.onGatewayChange()
	}
}

// SetDUIDType configures the DUID type for an interface's DHCPv6 client.
// Must be called before Start(). Valid types: "duid-ll", "duid-llt".
func (m *Manager) SetDUIDType(ifaceName, duidType string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.duidTypes[ifaceName] = duidType
}

// SetDHCPv4Options configures DHCPv4 client behavior for an interface.
// Must be called before Start().
func (m *Manager) SetDHCPv4Options(ifaceName string, opts *DHCPv4Options) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v4opts[ifaceName] = opts
}

// SetUnchangedLeaseCallback registers the optional hook for a successful lease
// renewal whose installed content is unchanged. Set it before client goroutines
// start. The hook runs outside the manager lock, but ON the client goroutine
// that committed the renewal (#16559): it must never block uncancellably
// (e.g. park on a semaphore an apply holds while that apply stops this
// client), or Reconcile's wait on this client's done channel deadlocks
// against it. Hooks should signal an owner goroutine (non-blocking send)
// rather than applying inline.
func (m *Manager) SetUnchangedLeaseCallback(fn func()) {
	m.mu.Lock()
	m.onUnchangedLease = fn
	m.mu.Unlock()
}

// SetDHCPv6Options configures DHCPv6 client behavior for an interface.
// Must be called before Start().
func (m *Manager) SetDHCPv6Options(ifaceName string, opts *DHCPv6Options) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.v6opts[ifaceName] = opts
}

// v6RAOptsLocked returns the DHCPv6 options used for RA/PD projection:
// Reconcile's authoritative m.v6opts when populated, falling back to
// AdoptPersistedLeases' pre-Reconcile staged options during startup apply
// (#18989). Caller MUST hold m.mu.
func (m *Manager) v6RAOptsLocked(ifaceName string) *DHCPv6Options {
	if opts := m.v6opts[ifaceName]; opts != nil {
		return opts
	}
	return m.adoptedV6RAOpts[ifaceName]
}

// PinnedPrefixesForRA returns the parsed pin set of the DHCPv6 client
// on ifaceName (#12533), for the daemon to stamp onto the RA config of
// that client's RA target. Nil when the client has no pins.
func (m *Manager) PinnedPrefixesForRA(ifaceName string) []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	opts := m.v6RAOptsLocked(ifaceName)
	if opts == nil {
		return nil
	}
	return ParsePinnedPrefixes12533(opts.PinnedPrefixes)
}

// DelegatedPrefixes returns a snapshot of all live delegated prefixes.
// Expired prefixes are pruned (and a recompile scheduled) first (#14598).
func (m *Manager) DelegatedPrefixes() []DelegatedPrefix {
	now := dhcpTimeNow()
	m.mu.Lock()
	changed := m.pruneExpiredDelegatedLocked(now)
	var result []DelegatedPrefix
	for _, pds := range m.delegatedPDs {
		result = append(result, pds...)
	}
	m.mu.Unlock()
	if changed {
		m.scheduleRecompile()
	}
	return result
}

// PDRAMapping holds a delegated prefix and the downstream interface
// where it should be advertised via Router Advertisement.
type PDRAMapping struct {
	DelegatedPrefix
	RAIface    string // downstream interface for RA
	SubPrefLen int    // sub-prefix length (0 = use delegated prefix as-is)
}

// livePDsForRALocked snapshots live delegated prefixes with RA targets.
// Caller holds m.mu.
func (m *Manager) livePDsForRALocked(now time.Time) []PDRAMapping {
	var result []PDRAMapping
	for ifName, pds := range m.delegatedPDs {
		opts := m.v6RAOptsLocked(ifName)
		if opts == nil || opts.RAIface == "" {
			continue
		}
		for _, dp := range pds {
			_, valid := dp.RemainingLifetimes(now)
			if valid == 0 && !dp.Obtained.IsZero() && dp.ValidLifetime > 0 {
				continue
			}
			result = append(result, PDRAMapping{
				DelegatedPrefix: dp,
				RAIface:         opts.RAIface,
				SubPrefLen:      opts.PDSubLen,
			})
		}
	}
	return result
}

// deprecatedPDsForRALocked snapshots deprecated delegated prefixes with RA
// targets. Caller holds m.mu.
func (m *Manager) deprecatedPDsForRALocked(now time.Time) []PDRAMapping {
	var result []PDRAMapping
	for _, deps := range m.deprecatedPDs {
		for _, entry := range deps {
			if entry.raIface == "" {
				continue
			}
			_, valid := entry.dp.RemainingLifetimes(now)
			if valid == 0 && !entry.dp.Obtained.IsZero() && entry.dp.ValidLifetime > 0 {
				continue
			}
			result = append(result, PDRAMapping{
				DelegatedPrefix: entry.dp,
				RAIface:         entry.raIface,
				SubPrefLen:      entry.subPrefLen,
			})
		}
	}
	return result
}

func sortDeprecatedPDRAMappings(result []PDRAMapping) {
	sort.Slice(result, func(i, j int) bool {
		if result[i].Interface != result[j].Interface {
			return result[i].Interface < result[j].Interface
		}
		if result[i].RAIface != result[j].RAIface {
			return result[i].RAIface < result[j].RAIface
		}
		if pi, pj := result[i].Prefix.String(), result[j].Prefix.String(); pi != pj {
			return pi < pj
		}
		return result[i].SubPrefLen < result[j].SubPrefLen
	})
}

// DelegatedPrefixesForRA returns live delegated prefixes that have an RA
// target, with the GRANTED lifetimes and original Obtained preserved
// (#15057). The consumer (buildRAConfigs) derives the absolute expiry
// from Obtained+granted and computes the remaining lifetime at send
// time, so this snapshot is stable across calls as wall time advances.
// Expired prefixes are pruned and never returned.
func (m *Manager) DelegatedPrefixesForRA() []PDRAMapping {
	now := dhcpTimeNow()
	m.mu.Lock()
	changed := m.pruneExpiredDelegatedLocked(now)
	result := m.livePDsForRALocked(now)
	m.mu.Unlock()
	if changed {
		m.scheduleRecompile()
	}
	return result
}

// DeprecatedDelegatedPrefixesForRA returns withdrawn, refused, or replaced
// delegated prefixes still within their bounded RFC 7084 L-13 / RFC 9096 §3.5
// deprecation window (PreferredLifetime=0, ValidLifetime <= min(remaining, 2h),
// #19266). Expired entries are pruned (scheduling a recompile) and omitted.
// Results are returned in deterministic sorted order so callers' digests and
// config comparisons do not flap across map iterations.
func (m *Manager) DeprecatedDelegatedPrefixesForRA() []PDRAMapping {
	now := dhcpTimeNow()
	m.mu.Lock()
	changed := m.pruneExpiredDeprecatedLocked(now)
	result := m.deprecatedPDsForRALocked(now)
	m.mu.Unlock()
	if changed {
		m.scheduleRecompile()
	}
	sortDeprecatedPDRAMappings(result)
	return result
}

// DelegatedAndDeprecatedPrefixesForRA returns both live and deprecated RA
// delegated prefixes from a single m.mu lock hold (#19266), so consumers such
// as buildRAConfigs cannot observe a torn empty pair across a re-delegation or
// withdrawal transition.
func (m *Manager) DelegatedAndDeprecatedPrefixesForRA() (live, deprecated []PDRAMapping) {
	now := dhcpTimeNow()
	m.mu.Lock()
	changedLive := m.pruneExpiredDelegatedLocked(now)
	changedDep := m.pruneExpiredDeprecatedLocked(now)
	live = m.livePDsForRALocked(now)
	deprecated = m.deprecatedPDsForRALocked(now)
	m.mu.Unlock()
	if changedLive || changedDep {
		m.scheduleRecompile()
	}
	sortDeprecatedPDRAMappings(deprecated)
	return live, deprecated
}

// AdoptPersistedLeases re-adopts persisted unexpired leases for the
// given specs (#16566, #18989), installing them into Leases() /
// DelegatedPrefixesForRA() so the startup apply renders the DHCP
// default/classless routes, DNS, ipmon next-hops, and PD-RA before any
// client starts. Callers (the daemon) invoke it in applyConfigLocked before
// applyMgmtVRFRoutes; Start re-checks per client as a backstop.
//
// On every call (including after the one-shot adoption latch has fired),
// AdoptPersistedLeases also prunes any orphan lease/PD entries that have no
// running client in m.clients and are absent from specs — closing the case
// where an earlier apply adopted a lease, aborted before Reconcile/Start,
// and a subsequent commit removed DHCP from that interface.
func (m *Manager) AdoptPersistedLeases(specs []ClientSpec) {
	desired := make(map[clientKey]ClientSpec, len(specs))
	for _, s := range specs {
		desired[clientKey{iface: s.Iface, family: s.Family}] = s
	}

	m.mu.Lock()
	if m.resetFenced {
		m.mu.Unlock()
		return
	}
	pruned := m.pruneOrphanLeasesLocked(desired)
	// Stage DHCPv6 RA/PD metadata for desired v6 specs that Reconcile has not
	// yet populated into m.v6opts, so startup buildRAConfigs sees re-adopted
	// IA_PD prefixes and pins before reconcileDHCPClients runs (#18989).
	for key, s := range desired {
		if key.family != AFInet6 {
			continue
		}
		if _, hasLiveOpts := m.v6opts[key.iface]; hasLiveOpts {
			delete(m.adoptedV6RAOpts, key.iface)
			continue
		}
		if s.V6 != nil {
			if m.adoptedV6RAOpts == nil {
				m.adoptedV6RAOpts = make(map[string]*DHCPv6Options)
			}
			m.adoptedV6RAOpts[key.iface] = s.V6
		} else {
			delete(m.adoptedV6RAOpts, key.iface)
		}
	}
	adopted := m.adoptedOnce
	m.adoptedOnce = true
	var candidates []clientKey
	if !adopted {
		for _, s := range specs {
			key := clientKey{iface: s.Iface, family: s.Family}
			if _, running := m.clients[key]; running {
				continue
			}
			if m.leases[key] != nil {
				continue
			}
			candidates = append(candidates, key)
		}
	}
	m.mu.Unlock()

	m.cleanupPrunedOrphans(pruned)
	if adopted {
		return
	}

	gwChanged := false
	for _, key := range candidates {
		lease, pds := m.loadVerifiedPersistedLease(key, desired[key].DUIDType)
		if lease == nil {
			continue
		}
		m.mu.Lock()
		installed := false
		if !m.resetFenced {
			if _, running := m.clients[key]; !running {
				installed = m.installAdoptedLeaseLocked(key, lease, pds)
			}
		}
		m.mu.Unlock()
		if installed {
			slog.Info("DHCP: re-adopted persisted lease after restart",
				"interface", key.iface, "family", key.family,
				"address", lease.Address, "expires", lease.ExpiresAt())
			if lease.Gateway.IsValid() {
				gwChanged = true
			}
		}
	}
	if gwChanged {
		m.fireGatewayChange()
	}
}

// SetProtectedIPv6Prefixes installs the configured-prefix set an IA_PD
// delegation must not overlap (#10856). The daemon calls it on every config
// apply, before the client reconcile, so renewals always validate against the
// current configuration. The slice is copied and stored masked; passing nil
// clears the set. This is deliberately NOT part of DHCPv6Options or the
// reconcile fingerprint: a protected-prefix change must not restart clients
// or drop held leases — the next renewal re-validates each delegation, and
// the RA sink enforces the overlap immediately.
func (m *Manager) SetProtectedIPv6Prefixes(prefixes []netip.Prefix) {
	masked := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is6() {
			masked = append(masked, p.Masked())
		}
	}
	m.mu.Lock()
	if len(masked) == 0 {
		m.protectedPDOverlaps = nil
	} else {
		m.protectedPDOverlaps = masked
	}
	m.mu.Unlock()
}

// protectedIPv6Prefixes snapshots the protected-prefix set for the decode
// path. Callers must not retain or mutate the returned slice.
func (m *Manager) protectedIPv6Prefixes() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.protectedPDOverlaps
}

// SetProtectedIPv4Prefixes installs the configured IPv4 prefix set a
// DHCPv4 lease must not overlap (#14728, v4 analogue of
// SetProtectedIPv6Prefixes). The daemon calls it on every config apply,
// before the client reconcile. The slice is copied and stored masked;
// passing nil clears the set. Deliberately NOT part of the reconcile
// fingerprint: renewals re-validate against the current set.
func (m *Manager) SetProtectedIPv4Prefixes(prefixes []netip.Prefix) {
	masked := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is4() {
			masked = append(masked, p.Masked())
		}
	}
	m.mu.Lock()
	if len(masked) == 0 {
		m.protectedV4Overlaps = nil
	} else {
		m.protectedV4Overlaps = masked
	}
	m.mu.Unlock()
}

// protectedIPv4Prefixes snapshots the protected IPv4 set for the decode
// path. Callers must not retain or mutate the returned slice.
func (m *Manager) protectedIPv4Prefixes() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.protectedV4Overlaps
}

// Start begins a DHCP client for the given interface and address family.
// Start reports whether a client for the key is registered when it
// returns: true if this call started one or one was already running,
// false if the key has no option state (the desired-config signal —
// SetDHCPv*Options/Reconcile install it, Reconcile prunes it for
// removed clients). The membership check lives INSIDE the registration
// lock so check-and-register is atomic: a Renew racing a removal
// Reconcile cannot observe membership, lose the lock, and register a
// client for a key the Reconcile just deconfigured (Codex review on
// PR #1815, round 5).
func (m *Manager) Start(ctx context.Context, ifaceName string, af AddressFamily) bool {
	key := clientKey{iface: ifaceName, family: af}

	m.mu.Lock()
	if m.resetFenced {
		m.mu.Unlock()
		slog.Info("DHCP: start refused; manager fenced for factory reset",
			"interface", ifaceName, "family", af)
		return false
	}
	if _, exists := m.clients[key]; exists {
		m.mu.Unlock()
		return true
	}
	desired := false
	switch af {
	case AFInet:
		_, desired = m.v4opts[ifaceName]
	case AFInet6:
		_, desired = m.v6opts[ifaceName]
	}
	if !desired {
		m.mu.Unlock()
		slog.Info("DHCP: start refused; no option state for client",
			"interface", ifaceName, "family", af)
		return false
	}
	_, alreadyHasLease := m.leases[key]
	wantDUIDType := ""
	if af == AFInet6 {
		wantDUIDType = m.duidTypes[ifaceName]
	}
	var (
		candLease    *Lease
		candPDs      []DelegatedPrefix
		newlyAdopted bool
	)
	if !alreadyHasLease {
		m.mu.Unlock()

		// #16566 / #18989: load and kernel-verify any persisted unexpired
		// lease outside m.mu (file I/O + netlink AddrList) WITHOUT mutating
		// m.leases / m.delegatedPDs yet. Re-acquire m.mu once below to verify
		// !exists && desired && m.leases[key] == nil and atomically install
		// the lease alongside m.clients[key], eliminating lock-drop clobber
		// and removed-key publication races.
		candLease, candPDs = m.loadVerifiedPersistedLease(key, wantDUIDType)

		m.mu.Lock()
		if m.resetFenced {
			m.mu.Unlock()
			slog.Info("DHCP: start refused; manager fenced for factory reset during adoption",
				"interface", ifaceName, "family", af)
			return false
		}
		if _, exists := m.clients[key]; exists {
			m.mu.Unlock()
			return true
		}
		desired = false
		switch af {
		case AFInet:
			_, desired = m.v4opts[ifaceName]
		case AFInet6:
			_, desired = m.v6opts[ifaceName]
		}
		if !desired {
			m.mu.Unlock()
			slog.Info("DHCP: start refused; client removed from config during adoption",
				"interface", ifaceName, "family", af)
			return false
		}
		newlyAdopted = m.installAdoptedLeaseLocked(key, candLease, candPDs)
	}

	// Use an independent context so DHCP clients are decoupled from the
	// daemon lifecycle. Only an explicit stop (Reconcile removal, Renew,
	// StopAll, FenceForReset) cancels a client. During graceful restart
	// (SIGTERM), the process exits without calling StopAll(), so addresses
	// stay on interfaces for the next daemon to reuse — and, since #16566
	// (identity-bound since #19263), the persisted lease is re-adopted above
	// so routes/DNS/PD survive same-boot restarts too.
	cctx, cancel := context.WithCancel(context.Background())
	dc := &dhcpClient{
		cancel:      cancel,
		done:        make(chan struct{}),
		fingerprint: m.configFingerprintLocked(key),
	}
	m.clients[key] = dc
	runFn := m.runClientForTest
	m.mu.Unlock()

	if newlyAdopted {
		slog.Info("DHCP: re-adopted persisted lease after restart",
			"interface", key.iface, "family", key.family,
			"address", candLease.Address, "expires", candLease.ExpiresAt())
		// When Start itself is the path that adopts the lease (backstop when
		// no pre-apply AdoptPersistedLeases ran for this key), runDHCPv4 /
		// runDHCPv6 enters the T1 renewal cycle directly without calling
		// commitLease, so notify onGatewayChange / scheduleRecompile now to
		// install management-VRF/FRR routes, DNS, and PD-RA immediately.
		if candLease.Gateway.IsValid() {
			m.fireGatewayChange()
		}
		m.scheduleRecompile()
	}

	slog.Info("DHCP: starting client", "interface", ifaceName, "family", af)

	go func() {
		// Defer order matters: finishClient (deregister + lease/address
		// cleanup) runs BEFORE close(done), so anyone waiting on done
		// observes a clean registry. The deregistration covers ALL
		// terminal exits (#1793) — cancellation, DHCPv4 max
		// retransmissions, DHCPv6 link-local abort — not just Renew,
		// so a future Start for this key is never a permanent no-op.
		defer close(dc.done)
		defer m.finishClient(key, dc)
		if runFn != nil {
			runFn(cctx, ifaceName, af)
			return
		}
		switch af {
		case AFInet:
			m.runDHCPv4(cctx, ifaceName)
		case AFInet6:
			m.runDHCPv6(cctx, ifaceName)
		}
	}()
	return true
}

// finishClient runs in the client goroutine's defer on every exit path.
// It deregisters the registry entry (only if it still maps to this exact
// client — Renew deletes/re-adds entries, so a pointer compare guards
// against clobbering a successor) and cleans up any lease record and
// interface address the run loop left behind (some cancellation
// interleavings exit the run loop without hitting its own ctx.Done
// cleanup branches).
//
// #1844: this is the lease-record removal owner — it covers the
// terminal exits the run-loop ctx.Done branches never see (cancel
// mid-exchange, DHCPv4 max-retransmission, DHCPv6 link-local abort) —
// so the gateway-change hook fires here unconditionally on the real
// cleanup path. Firing only from the run-loop inline delete sites
// would leave a stale gateway in the ip-monitoring overlay after such
// an exit (a silent blackhole). The successor-guard early return does
// NOT fire (this call changed no lease state). Lease expiry in the
// T2-failure reacquisition path uses abandonLeaseAfterExpiry, which
// routes removal through the same gateway/recompile notifications so
// the overlay and compiled routes withdraw with the address.
func (m *Manager) finishClient(key clientKey, dc *dhcpClient) {
	m.mu.Lock()
	cur, ok := m.clients[key]
	if !ok || cur != dc {
		// A successor client already replaced (or removed) this key.
		// Its lease / delegated-PD records belong to the successor —
		// a delayed defer from the OLD client must not delete them
		// (AGY review on PR #1815: unguarded cleanup let a slow old
		// defer clobber the new client's lease).
		m.mu.Unlock()
		return
	}
	delete(m.clients, key)
	lease := m.leases[key]
	delete(m.leases, key)
	var hadPDOrDep bool
	if key.family == AFInet6 {
		hadPDOrDep = len(m.delegatedPDs[key.iface]) > 0 || len(m.deprecatedPDs[key.iface]) > 0
		delete(m.delegatedPDs, key.iface)
		delete(m.deprecatedPDs, key.iface)
	}
	fenced := m.resetFenced
	m.mu.Unlock()

	if fenced {
		return
	}
	if lease != nil {
		m.deletePersistedLease(key)
	}
	if lease != nil && lease.Address.IsValid() {
		m.removeAddress(key.iface, lease)
	}
	m.fireGatewayChange()
	// #4874 A2 / #19266: a terminal exit that removed a committed lease, live
	// PD, or retained deprecated PD must re-render compiled state so FRR
	// routes and standalone RA senders (including PD-only deprecation senders)
	// tear down cleanly.
	if lease != nil || hadPDOrDep {
		m.scheduleRecompile()
	}
}

// abandonLeaseAfterExpiry removes the exact committed lease whose run loop
// reached its absolute Obtained+LeaseTime deadline. A v6 expiry also drops
// delegated prefixes; both notification paths run after the manager lock is
// released.
func (m *Manager) abandonLeaseAfterExpiry(key clientKey, expected *Lease) {
	if expected == nil {
		return
	}

	m.mu.Lock()
	if m.leases[key] != expected {
		m.mu.Unlock()
		return
	}
	delete(m.leases, key)
	if key.family == AFInet6 {
		if oldPDs := m.delegatedPDs[key.iface]; len(oldPDs) > 0 {
			delete(m.delegatedPDs, key.iface)
			// #19266: naturally expired PDs are skipped inside
			// recordDeprecatedPDsLocked (remValid==0); prematurely abandoned
			// PDs (e.g. #5927 IA_NA valid=0 invalidation while PD had
			// remaining lifetime) enter bounded PreferredLifetime=0
			// deprecation.
			m.recordDeprecatedPDsLocked(key.iface, oldPDs, dhcpTimeNow())
		}
	}
	m.mu.Unlock()

	m.deletePersistedLease(key)
	if expected.Address.IsValid() {
		m.removeAddress(key.iface, expected)
	}
	m.fireGatewayChange()
	m.scheduleRecompile()
}

// clearDelegatedPDs drops the stored delegated-prefix set for key's
// interface after an explicit IA_PD refusal (#15224, A39-02), so
// DelegatedPrefixesForRA stops advertising the refused prefix
// immediately. The lease record itself is left in place (the run loop
// re-acquires next; expiry still owns lease teardown), but a recompile
// is scheduled so the RA desired set reconverges. A no-op when nothing
// is stored, so a refusal with no held delegation stays silent.
func (m *Manager) clearDelegatedPDs(key clientKey, expected *Lease) {
	m.mu.Lock()
	if expected != nil && m.leases[key] != expected {
		m.mu.Unlock()
		return
	}
	oldPDs, had := m.delegatedPDs[key.iface]
	if had {
		delete(m.delegatedPDs, key.iface)
		// #19266: retain the refused prefix in bounded PreferredLifetime=0
		// deprecation so LAN hosts deprecate it per RFC 7084 L-13 while
		// DelegatedPrefixes/DelegatedPrefixesForRA remain empty (#15224).
		m.recordDeprecatedPDsLocked(key.iface, oldPDs, dhcpTimeNow())
	}
	m.mu.Unlock()
	if had {
		if cur := m.LeaseFor(key.iface, key.family); cur != nil {
			m.persistLease(key, cur)
		}
		m.scheduleRecompile()
	}
}

// withdrawDelegatedPDs applies an explicit per-prefix IA_PD withdrawal
// (ValidLifetime == 0) when a PD-only Reply carried no address and no live
// prefix (#19266). Co-held live prefixes not named in withdrawn are preserved;
// departed non-expired prefixes enter the bounded PreferredLifetime=0
// deprecation set. Returns the remaining live prefixes and whether any stored
// PD or deprecation state changed (recompile armed when true).
func (m *Manager) withdrawDelegatedPDs(key clientKey, expected *Lease, committedPDs, withdrawn []DelegatedPrefix) ([]DelegatedPrefix, bool) {
	now := dhcpTimeNow()
	m.mu.Lock()
	if expected != nil && m.leases[key] != expected {
		m.mu.Unlock()
		return committedPDs, false
	}
	oldPDs := m.delegatedPDs[key.iface]
	if len(oldPDs) == 0 && len(committedPDs) > 0 {
		oldPDs = committedPDs
	}
	remaining, apply := reconcileDelegatedPDs(oldPDs, nil, withdrawn, now)
	if !apply {
		m.mu.Unlock()
		return oldPDs, false
	}
	if len(remaining) > 0 {
		m.delegatedPDs[key.iface] = remaining
	} else {
		delete(m.delegatedPDs, key.iface)
	}
	depChanged := m.reconcileDeprecatedPDsLocked(key.iface, oldPDs, remaining, now)
	changed := delegatedPrefixesChanged(oldPDs, remaining) || depChanged
	m.mu.Unlock()
	if changed {
		if cur := m.LeaseFor(key.iface, key.family); cur != nil {
			m.persistLease(key, cur)
		}
		m.scheduleRecompile()
	}
	return remaining, changed
}

// errDHCPResetFenced is returned by Renew and saveDUID while the DHCP manager
// is fenced for a factory reset (#19263).
var errDHCPResetFenced = errors.New("DHCP manager fenced for factory reset")

// Renew restarts the DHCP client for the specified interface and address
// family, causing it to go through a fresh DISCOVER/REQUEST cycle.
// Returns an error if no DHCP client is running for the interface.
func (m *Manager) Renew(ifaceName string) error {
	// Try both v4 and v6
	renewed := false
	for _, af := range []AddressFamily{AFInet, AFInet6} {
		key := clientKey{iface: ifaceName, family: af}
		m.mu.Lock()
		if m.resetFenced {
			m.mu.Unlock()
			return errDHCPResetFenced
		}
		dc, exists := m.clients[key]
		m.mu.Unlock()

		if !exists {
			continue
		}

		// Stop the existing client. Do NOT pre-delete the registry
		// entry: finishClient owns deregistration and the lease /
		// delegated-PD / address cleanup, and its pointer guard
		// early-returns when the entry is already gone — a pre-delete
		// here would skip that cleanup entirely when cancellation
		// lands mid-exchange (Codex review on PR #1815). Waiting on
		// done guarantees finishClient has completed before restart.
		dc.cancel()
		<-dc.done

		// Restart. Renew is reachable from gRPC outside applySem, so a
		// concurrent Reconcile may have removed this client from
		// config after we captured dc above; Start performs the
		// desired-set membership check atomically with registration
		// (under m.mu) and refuses to resurrect a deconfigured client
		// — a check here would go stale before Start takes the lock
		// (Codex review on PR #1815, rounds 3-5).
		if !m.Start(context.Background(), ifaceName, af) {
			slog.Info("DHCP: renew skipped restart; client removed from config",
				"interface", ifaceName, "family", af)
			continue
		}
		renewed = true
		slog.Info("DHCP client renewed", "interface", ifaceName, "family", af)
	}
	if !renewed {
		return fmt.Errorf("no DHCP client running on interface %s", ifaceName)
	}
	return nil
}

// StopAll stops all running DHCP clients and releases leases. Registry
// entries are cleared by each client's finishClient defer, which runs
// before its done channel closes, so the registry is empty when StopAll
// returns.
func (m *Manager) StopAll() {
	m.mu.Lock()
	clients := make(map[clientKey]*dhcpClient, len(m.clients))
	for k, v := range m.clients {
		clients[k] = v
	}
	m.mu.Unlock()

	for _, dc := range clients {
		dc.cancel()
		<-dc.done
	}

	m.mu.Lock()
	clear(m.deprecatedPDs)
	if m.recompileTimer != nil {
		m.recompileTimer.Stop()
		m.recompileTimer = nil
	}
	m.mu.Unlock()
}

// FenceForReset stops all running DHCP clients, blocks new client starts and
// renewals, and fences + drains durable lease and DUID disk writes (#19263).
// Called by Daemon.factoryReset under applySem BEFORE the wipe erases
// <config-root>/dhcp-lease-* and dhcpv6-duid-* so an active renewal racing
// zeroize cannot recreate erased files post-wipe.
//
// Unlike Quiesce, FenceForReset does NOT wait on recompileWG (which may be
// parked on applySem in onDHCPAddressChange -> deadlock). Unlike StopAll,
// client cancellation under the reset fence skips kernel address removal and
// lease-file deletion so a DHCP management link remains reachable for the RPC
// response and a refused/failed reset remains recoverable via UnfenceForReset.
func (m *Manager) FenceForReset() {
	m.mu.Lock()
	m.resetFenced = true
	if m.recompileTimer != nil {
		m.recompileTimer.Stop()
		m.recompileTimer = nil
	}
	clients := make(map[clientKey]*dhcpClient, len(m.clients))
	for k, v := range m.clients {
		clients[k] = v
	}
	m.mu.Unlock()

	// Fence and drain any in-flight persistLease / saveDUID / deletePersistedLease
	// before cancelling clients or returning to the wipe. Never nested with m.mu.
	m.persistMu.Lock()
	m.persistFenced = true
	m.persistMu.Unlock()

	for _, dc := range clients {
		dc.cancel()
		<-dc.done
	}

	m.mu.Lock()
	clear(m.deprecatedPDs)
	if m.recompileTimer != nil {
		m.recompileTimer.Stop()
		m.recompileTimer = nil
	}
	m.mu.Unlock()
}

// UnfenceForReset lifts the factory-reset client and persistence fence after
// a failed/refused reset so the daemon can reconcile and restart clients
// cleanly (#19263). Cached in-memory DUIDs are cleared so a partial wipe that
// already unlinked dhcpv6-duid-* cannot leave m.duids diverging from disk.
func (m *Manager) UnfenceForReset() {
	m.persistMu.Lock()
	m.persistFenced = false
	m.persistMu.Unlock()

	m.mu.Lock()
	clear(m.duids)
	m.resetFenced = false
	m.mu.Unlock()
}

func (m *Manager) isResetFenced() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resetFenced
}

// Close releases the netlink handle.
func (m *Manager) Close() {
	if m.nlHandle != nil {
		m.nlHandle.Close()
	}
}

// applyAddress sets the DHCP-obtained address on the interface via netlink,
// and installs a default route via the gateway if provided.
//
// #15071: the address is installed with the lease's remaining kernel
// lifetimes (ValidLft/PreferedLft from kernelAddrLifetimes) so the
// kernel expires it at the valid-lifetime boundary even if userspace
// removal (stop / abandon / finishClient) is missed. Previously
// AddrReplace carried no lifetimes, so a missed AddrDel left the WAN
// address bound forever.
func (m *Manager) applyAddress(ifaceName string, lease *Lease) error {
	if m.isResetFenced() {
		return errDHCPResetFenced
	}
	if m.nlHandle == nil {
		if m.applyAddressForTest != nil {
			return m.applyAddressForTest(ifaceName, lease)
		}
		return nil // test-constructed Manager without netlink
	}
	link, err := m.nlHandle.LinkByName(ifaceName)
	if err != nil {
		return fmt.Errorf("link lookup %s: %w", ifaceName, err)
	}

	validLft, prefLft := kernelAddrLifetimes(lease, time.Now())
	addr := &netlink.Addr{
		IPNet:       prefixToIPNet(lease.Address),
		ValidLft:    validLft,
		PreferedLft: prefLft,
	}

	if err := m.nlHandle.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("addr replace: %w", err)
	}

	// Routes are programmed via FRR by the daemon's recompile callback.

	return nil
}

// addrRemoveOutcome distinguishes whether a prerequisite kernel address
// deletion actually deleted the address, confirmed it was already absent, or
// failed with an uncertain error where the address may still be installed
// (#19887).
type addrRemoveOutcome int

const (
	addrRemoveDeleted addrRemoveOutcome = iota
	addrRemoveAbsent
	addrRemoveUncertain
)

func classifyLinkLookupRemoveErr(err error) addrRemoveOutcome {
	if err == nil {
		return addrRemoveDeleted
	}
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) || errors.Is(err, syscall.ENODEV) {
		return addrRemoveAbsent
	}
	return addrRemoveUncertain
}

func classifyAddrDelErr(err error) addrRemoveOutcome {
	if err == nil {
		return addrRemoveDeleted
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENODEV) {
		return addrRemoveAbsent
	}
	return addrRemoveUncertain
}

// removeAddress removes the DHCP address and default route from the interface.
// It returns a typed outcome so remove-first callers (#19887) can distinguish
// confirmed deletion or absence from an uncertain failure where the previous
// address may still remain installed as the kernel primary.
func (m *Manager) removeAddress(ifaceName string, lease *Lease) (addrRemoveOutcome, error) {
	if lease == nil || !lease.Address.IsValid() {
		return addrRemoveAbsent, nil
	}
	if m.isResetFenced() {
		return addrRemoveUncertain, errDHCPResetFenced
	}
	if m.nlHandle == nil {
		if m.removeAddressResultForTest != nil {
			return m.removeAddressResultForTest(ifaceName, lease)
		}
		if m.removeAddressForTest != nil {
			m.removeAddressForTest(ifaceName, lease)
		}
		return addrRemoveDeleted, nil // test-constructed Manager without netlink
	}
	return m.removeAddressViaOps(ifaceName, lease, m.nlHandle.LinkByName, m.nlHandle.AddrDel)
}

func (m *Manager) removeAddressViaOps(
	ifaceName string,
	lease *Lease,
	linkByName func(string) (netlink.Link, error),
	addrDel func(netlink.Link, *netlink.Addr) error,
) (addrRemoveOutcome, error) {
	link, err := linkByName(ifaceName)
	if err != nil {
		if classifyLinkLookupRemoveErr(err) == addrRemoveAbsent {
			return addrRemoveAbsent, nil
		}
		slog.Warn("DHCP: failed to look up link for address removal",
			"interface", ifaceName, "address", lease.Address, "err", err)
		return addrRemoveUncertain, fmt.Errorf("link lookup %s: %w", ifaceName, err)
	}

	addr := &netlink.Addr{
		IPNet: prefixToIPNet(lease.Address),
	}
	if err := addrDel(link, addr); err != nil {
		if classifyAddrDelErr(err) == addrRemoveAbsent {
			return addrRemoveAbsent, nil
		}
		slog.Warn("DHCP: failed to remove address",
			"interface", ifaceName, "address", lease.Address, "err", err)
		return addrRemoveUncertain, fmt.Errorf("addr del %s on %s: %w", lease.Address, ifaceName, err)
	}

	// Routes are cleaned up via FRR config removal.
	return addrRemoveDeleted, nil
}

// recompileDebounce is how long scheduleRecompile coalesces address-change
// notifications before dispatching the callback. It is a package var only so a
// test can drive the post-quiesce timer race deterministically in milliseconds
// instead of sleeping past a 2s wall clock; production never changes it.
//
// The DURATION is itself part of the #6788 hazard: 2s is long enough for a
// lease event arriving just before SIGTERM to fire its callback after the
// shutdown apply drain has already completed.
var recompileDebounce = 2 * time.Second

// Quiesce stops the address-change callback machinery WITHOUT stopping the
// DHCP clients or touching a single lease (#6788).
//
// It is deliberately NOT StopAll, and the difference is the whole point.
// StopAll cancels every client, and a cancelled client runs finishClient, which
// calls removeAddress: on a box whose management interface is DHCP (fxp0), that
// strips the management address during shutdown and leaves it stripped across a
// graceful restart. The comment on the client context in startClient states
// that contract explicitly — clients are decoupled from the daemon lifecycle so
// "during graceful restart (SIGTERM), the process exits without calling
// StopAll(), so addresses stay on interfaces for the next daemon to reuse".
// Quiesce preserves that: leases, addresses and client goroutines are left
// exactly as they are, and only the notification path is shut off.
//
// What it stops is the debounce timer armed by scheduleRecompile, whose 2s
// delay is long enough to outlive the shutdown apply drain and fire the
// lease-change callback into a half-torn-down daemon. The latch makes that
// one-way: a scheduleRecompile that races Quiesce arms nothing, and a timer
// that has ALREADY fired and is running its callback is joined before Quiesce
// returns, so the caller can order its own teardown after it.
//
// Idempotent, and safe on a nil-ish Manager built by a test.
func (m *Manager) Quiesce() {
	m.QuiesceBegin()
	// Join a callback that was already in flight when the latch was set.
	// scheduleRecompile's timer func takes recompileWG before it dispatches, so
	// after the latch no new callback can start and this waits out the one that
	// may already be running.
	m.recompileWG.Wait()
}

// QuiesceBegin latches quiesced=true and stops any pending recompile debounce
// timer without waiting for an already-in-flight callback (#19108). Callers
// that need a bounded shutdown join call WaitRecompileTimeout after cancelling
// the in-flight apply so a callback parked on applySem unwinds promptly.
func (m *Manager) QuiesceBegin() {
	m.mu.Lock()
	m.quiesced = true
	if m.recompileTimer != nil {
		m.recompileTimer.Stop()
		m.recompileTimer = nil
	}
	m.mu.Unlock()
}

// WaitRecompileTimeout latches QuiesceBegin (idempotent, preventing a race
// between scheduleRecompile's recompileWG.Add(1) and Wait) and joins any
// recompile callback already in flight, bounded by timeout (#19108). Returns
// true if the join completed before timeout.
func (m *Manager) WaitRecompileTimeout(timeout time.Duration) bool {
	m.QuiesceBegin()
	if timeout <= 0 {
		return false
	}
	done := make(chan struct{})
	go func() {
		m.recompileWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// QuiesceWithTimeout latches quiesced=true, stops any pending debounce timer,
// and joins an in-flight callback up to timeout (#19108).
func (m *Manager) QuiesceWithTimeout(timeout time.Duration) bool {
	m.QuiesceBegin()
	return m.WaitRecompileTimeout(timeout)
}

// Quiesced reports whether Quiesce has latched (#6788). Exported so a caller
// that owns teardown ordering can assert the latch rather than infer it.
func (m *Manager) Quiesced() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.quiesced
}

// scheduleRecompile debounces address change notifications.
func (m *Manager) scheduleRecompile() {
	m.mu.Lock()
	defer m.mu.Unlock()

	// #6788 / #19263: once quiesced or reset-fenced, arm nothing. Without this
	// a lease event racing shutdown or zeroize re-arms the 2s timer after the
	// fence stopped it.
	if m.quiesced || m.resetFenced {
		return
	}
	if m.recompileTimer != nil {
		m.recompileTimer.Stop()
	}
	m.recompileTimer = time.AfterFunc(recompileDebounce, func() {
		// Re-test the latch and take the WaitGroup under the SAME lock, then
		// dispatch. Both halves matter:
		//
		//   - The re-test is needed because time.Timer.Stop cannot un-fire an
		//     already-elapsed timer, so this func can be entered concurrently
		//     with Quiesce; a callback that dispatches after the latch is
		//     exactly the late apply #6788 closes.
		//   - Add(1) must happen HERE, not at arm time, and under mu. At arm
		//     time it would never be matched: Quiesce stops the timer, the func
		//     never runs, Done is never called, and Quiesce's Wait blocks
		//     forever. Under mu it is also race-free against Wait — Quiesce sets
		//     quiesced under mu before waiting, so a callback either registers
		//     before the latch (and is joined) or observes the latch and never
		//     registers. The counter cannot rise from zero concurrently with
		//     Wait. Same Add/Wait discipline as configstore's archiveWG (#5869).
		m.mu.Lock()
		if m.quiesced || m.resetFenced {
			m.mu.Unlock()
			return
		}
		m.recompileWG.Add(1)
		m.mu.Unlock()
		defer m.recompileWG.Done()

		if m.onAddressChange != nil {
			m.onAddressChange()
		}
	})
}

// prefixToIPNet converts netip.Prefix to *net.IPNet.
func prefixToIPNet(p netip.Prefix) *net.IPNet {
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4() {
		return &net.IPNet{
			IP:   addr.AsSlice(),
			Mask: net.CIDRMask(bits, 32),
		}
	}
	return &net.IPNet{
		IP:   addr.AsSlice(),
		Mask: net.CIDRMask(bits, 128),
	}
}
