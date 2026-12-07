// Package fabricsegment watches a chassis-cluster fabric link for evidence
// that its L2 segment is not private to the two cluster peers (#18719).
//
// The #10105 zone-encoded fabric stamp is unauthenticated: any host that can
// put frames on the fabric segment can clone it. The deployment constraint
// (a private two-peer L2 domain) cannot be proven from software, but a
// violation can be OBSERVED: frames on the fabric parent whose Ethernet
// source is neither this node's fabric MAC, nor the peer's fabric MAC, nor an
// xpf synthetic stamp. Another host's ARP/ND/DHCP, a switch's own IP
// chatter on the fabric VLAN and a misplugged NIC all show up that way. An
// adjacent switch's STP/LACP/LLDP does NOT count: those go to IEEE 802.1
// link-constrained groups a bridge never relays, so they prove a bridge port,
// not a third host, and a fabric on a dedicated switch VLAN stays private.
//
// Cost: the watcher never touches the AF_XDP fast path. It reads an
// AF_PACKET tap on the fabric parent, which only sees frames the XDP shim
// hands to the kernel (ARP, LLDP, NDP, kernel-forwarded traffic), behind a
// kernel cBPF filter that discards every frame from the two known fabric
// MACs, so userspace wakes only for a candidate foreign source. For unicast
// IP frames that the XDP shim redirects to the userspace helper (and which
// therefore never reach the AF_PACKET tap), the watcher also observes each
// fabric parent's cumulative UnstampedFabricIngressDrops counter from the
// helper status the daemon already polls (#18775), adding zero control-socket
// traffic.
package fabricsegment

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// AlarmHold is how long a foreign source keeps the alarm raised after its
// last frame. A foreign speaker is a property of the plant, not of one
// packet, so the alarm outlives the frame long enough to be read.
const AlarmHold = 15 * time.Minute

// maxTrackedMACs bounds the per-link foreign-source table so a frame storm
// with random source MACs cannot grow memory. The count keeps counting.
const maxTrackedMACs = 8

// Link names one fabric link the watcher samples.
type Link struct {
	Name          string // fab0 / fab1
	Parent        string // Linux name of the fabric parent netdev
	ParentIfindex int
	LocalMAC      net.HardwareAddr
	PeerMAC       net.HardwareAddr
}

func (l Link) key() string {
	return fmt.Sprintf("%s|%s|%d|%s|%s", l.Name, l.Parent, l.ParentIfindex, l.LocalMAC, l.PeerMAC)
}

type sourceRecord struct {
	firstSeen time.Time
	lastSeen  time.Time
	frames    uint64
}

// Tracker accumulates foreign-source evidence for one link. It is safe for
// concurrent use: the sampler goroutine observes, status readers summarize.
type Tracker struct {
	link Link

	// transitionMu keeps each state change paired with its callback in order.
	transitionMu sync.Mutex
	mu           sync.Mutex
	sources      map[string]*sourceRecord
	overflow     uint64 // frames from sources beyond maxTrackedMACs
	// overflowLast is the last frame from an untracked (overflow) source.
	// The alarm holds until it too is AlarmHold old, so a ninth source that
	// keeps sending after the eight tracked ones went quiet does not clear
	// and immediately re-raise the alarm.
	overflowLast time.Time
	raised       bool
	// #18775: per-link unstamped fabric-ingress drop evidence from the helper's
	// BindingStatus.UnstampedFabricIngressDrops (summed across bindings on
	// link.Parent). Independent hold window and raise-once/clear-once edges
	// from tap evidence so clearing one never prematurely clears the other.
	unstampedSeeded bool
	unstampedPrev   uint64    // last observed cumulative counter value
	unstampedDrops  uint64    // drops accumulated in the current active alarm episode
	unstampedLast   time.Time // time of the last observed counter increase
	unstampedRaised bool
	// #19489: per-link competing-MAC takeover attempts claiming this link's
	// pinned fabric peer IP in the kernel neighbor table. Independent hold
	// window and raise-once/clear-once edges from tap (#18719) and unstamped
	// (#18775) evidence so clearing one never prematurely clears another.
	conflictPeerIP       string
	conflictSources      map[string]*sourceRecord
	conflictOverflow     uint64
	conflictOverflowLast time.Time
	conflictRaised       bool
	retired              bool // sealed by Retire; a canceled sampler may still deliver one final packet
	// onTransition runs outside mu but while transitionMu serializes callbacks.
	// detail is the alarm summary on a raise, and the reason on a clear.
	// Nil means no callback.
	onTransition func(link Link, raised bool, detail string)
}

// ClearHoldExpired is the clear reason when no foreign source was seen for
// AlarmHold.
const ClearHoldExpired = "no non-peer source MAC seen within the hold window"

// ClearUnstampedHoldExpired is the clear reason when no unstamped
// fabric-ingress drop was observed for AlarmHold (#18775).
const ClearUnstampedHoldExpired = "no unstamped fabric-ingress drop seen within the hold window"

// ClearUnstampedRetiredPrefix prefixes the clear detail emitted when an active
// unstamped fabric-ingress alarm is retired, so logTransition pairs it with
// the #18775 clear message rather than the #18719 tap clear message (#18775).
const ClearUnstampedRetiredPrefix = "unstamped fabric ingress: "

// ClearConflictHoldExpired is the clear reason when no competing MAC claiming
// the pinned fabric peer address was observed for AlarmHold (#19489).
const ClearConflictHoldExpired = "no competing MAC for the pinned fabric peer address seen within the hold window"

// ClearConflictRetiredPrefix prefixes the clear detail emitted when an active
// peer-MAC conflict alarm is retired, so logTransition pairs it with the #19489
// clear message (#19489).
const ClearConflictRetiredPrefix = "fabric peer MAC conflict: "

// ClearWatcherDown is the clear reason when the hold window ran out while the
// sampler was not running: nothing was observed, which is not the same as a
// clean segment (#18751 review).
const ClearWatcherDown = "the hold window passed while the fabric-segment watcher was not running; the segment was unobserved, not clean"

// NewTracker returns a tracker for link.
func NewTracker(link Link, onTransition func(Link, bool, string)) *Tracker {
	return &Tracker{
		link:            link,
		sources:         map[string]*sourceRecord{},
		conflictSources: map[string]*sourceRecord{},
		onTransition:    onTransition,
	}
}

// isXPFSyntheticSource reports whether src is in xpf's own synthetic MAC
// namespace: the V1 zone stamp and RETH virtual MACs (02:bf:72:*) and the V2
// NAT-scope stamp (02:bf:73:*). These are the PEER's stamped redirects (or a
// forgery of them, which a source check cannot tell apart). They are never
// evidence of a third speaker by themselves.
func isXPFSyntheticSource(src net.HardwareAddr) bool {
	return len(src) == 6 && src[0] == 0x02 && src[1] == 0xbf && (src[2] == 0x72 || src[2] == 0x73)
}

// IsForeignSource reports whether a frame with source src on this link is
// evidence of a speaker other than the two cluster peers.
func (t *Tracker) IsForeignSource(src net.HardwareAddr) bool {
	if len(src) != 6 {
		return false
	}
	// A group (multicast) source is malformed and an all-zero source is a
	// placeholder; neither names a speaker.
	if src[0]&1 != 0 || isZeroMAC(src) {
		return false
	}
	if macEqual(src, t.link.LocalMAC) || macEqual(src, t.link.PeerMAC) {
		return false
	}
	return !isXPFSyntheticSource(src)
}

// isLinkConstrainedGroup reports whether dst is in the IEEE 802.1Q reserved
// block 01:80:c2:00:00:00-0f (STP/RSTP, slow protocols such as LACP, 802.1X,
// LLDP). A conformant bridge never relays a frame to one of these, so such a
// frame proves only that an ADJACENT bridge port exists, not that a third
// host shares the segment. A fabric carried on a dedicated switch VLAN is
// still a private two-peer segment and must not alarm on its switch's
// BPDUs or LLDP.
func isLinkConstrainedGroup(dst net.HardwareAddr) bool {
	return len(dst) == 6 && dst[0] == 0x01 && dst[1] == 0x80 && dst[2] == 0xc2 &&
		dst[3] == 0 && dst[4] == 0 && dst[5] <= 0x0f
}

// ObserveFrame records one received Ethernet frame (destination at [0:6],
// source at [6:12]). A runt and a frame to an IEEE 802.1 link-constrained
// group are not evidence. Observe does not retain the slice, so frame may be
// a reused receive buffer.
func (t *Tracker) ObserveFrame(frame []byte, now time.Time) {
	if len(frame) < 12 || isLinkConstrainedGroup(net.HardwareAddr(frame[0:6])) {
		return
	}
	t.Observe(net.HardwareAddr(frame[6:12]), now)
}

// Observe records one received frame's source MAC at now.
func (t *Tracker) Observe(src net.HardwareAddr, now time.Time) {
	if !t.IsForeignSource(src) {
		return
	}
	t.transitionMu.Lock()
	defer t.transitionMu.Unlock()

	key := src.String()
	t.mu.Lock()
	if t.retired {
		t.mu.Unlock()
		return
	}
	rec, ok := t.sources[key]
	switch {
	case ok:
		rec.lastSeen = now
		rec.frames++
	case len(t.sources) < maxTrackedMACs:
		t.sources[key] = &sourceRecord{firstSeen: now, lastSeen: now, frames: 1}
	default:
		t.overflow++
		t.overflowLast = now
	}
	fire := !t.raised
	t.raised = true
	summary := t.summaryLocked(now)
	t.mu.Unlock()
	if fire && t.onTransition != nil {
		t.onTransition(t.link, true, summary)
	}
}

// ObserveUnstampedIngressDrops records the cumulative unstamped fabric-ingress
// drop counter for this link's parent interface at now (#18775). The first
// observation seeds the baseline so a newly armed or re-keyed link does not
// alarm on historical drops. A counter decrease (helper restart or binding
// reset) re-baselines without wrapping uint64 or raising a false alarm. Any
// monotonic increase raises (or refreshes) the alarm for AlarmHold; a quiet
// counter clears once AlarmHold has elapsed since the last increase.
func (t *Tracker) ObserveUnstampedIngressDrops(total uint64, now time.Time) {
	t.transitionMu.Lock()
	defer t.transitionMu.Unlock()

	t.mu.Lock()
	if t.retired {
		t.mu.Unlock()
		return
	}
	if !t.unstampedSeeded {
		t.unstampedSeeded = true
		t.unstampedPrev = total
		t.mu.Unlock()
		return
	}
	if total < t.unstampedPrev {
		t.unstampedPrev = total
		fireClear := t.unstampedRaised && now.Sub(t.unstampedLast) > AlarmHold
		if fireClear {
			t.unstampedRaised = false
			t.unstampedDrops = 0
		}
		t.mu.Unlock()
		if fireClear && t.onTransition != nil {
			t.onTransition(t.link, false, ClearUnstampedHoldExpired)
		}
		return
	}
	delta := total - t.unstampedPrev
	t.unstampedPrev = total
	if delta == 0 {
		fireClear := t.unstampedRaised && now.Sub(t.unstampedLast) > AlarmHold
		if fireClear {
			t.unstampedRaised = false
			t.unstampedDrops = 0
		}
		t.mu.Unlock()
		if fireClear && t.onTransition != nil {
			t.onTransition(t.link, false, ClearUnstampedHoldExpired)
		}
		return
	}
	fireExpiredClear := t.unstampedRaised && now.Sub(t.unstampedLast) > AlarmHold
	if fireExpiredClear {
		t.unstampedRaised = false
		t.unstampedDrops = 0
	}
	t.unstampedDrops += delta
	t.unstampedLast = now
	fireRaise := !t.unstampedRaised
	t.unstampedRaised = true
	summary := t.unstampedSummaryLocked(now)
	t.mu.Unlock()
	if t.onTransition != nil {
		if fireExpiredClear {
			t.onTransition(t.link, false, ClearUnstampedHoldExpired)
		}
		if fireRaise {
			t.onTransition(t.link, true, summary)
		}
	}
}

// ObservePeerMACConflict records that competingMAC claimed peerIP in the
// kernel neighbor table while this link was pinned to t.link.PeerMAC (#19489).
// Invalid, zero, multicast, or equal-to-pinned MACs are ignored. Like tap and
// unstamped evidence, a conflict raises once, holds for AlarmHold after the
// last observation, and clears once on expiry or retirement.
func (t *Tracker) ObservePeerMACConflict(peerIP string, competingMAC net.HardwareAddr, now time.Time) {
	if len(competingMAC) != 6 || competingMAC[0]&1 != 0 || isZeroMAC(competingMAC) {
		return
	}
	if macEqual(competingMAC, t.link.PeerMAC) {
		return
	}
	t.transitionMu.Lock()
	defer t.transitionMu.Unlock()

	key := competingMAC.String()
	t.mu.Lock()
	if t.retired {
		t.mu.Unlock()
		return
	}
	if t.conflictSources == nil {
		t.conflictSources = map[string]*sourceRecord{}
	}
	if peerIP != "" {
		t.conflictPeerIP = peerIP
	}
	rec, ok := t.conflictSources[key]
	switch {
	case ok:
		rec.lastSeen = now
		rec.frames++
	case len(t.conflictSources) < maxTrackedMACs:
		t.conflictSources[key] = &sourceRecord{firstSeen: now, lastSeen: now, frames: 1}
	default:
		t.conflictOverflow++
		t.conflictOverflowLast = now
	}
	fire := !t.conflictRaised
	t.conflictRaised = true
	summary := t.conflictSummaryLocked(now)
	t.mu.Unlock()
	if fire && t.onTransition != nil {
		t.onTransition(t.link, true, summary)
	}
}

// mergePendingConflict transfers unexpired conflict observations recorded on
// Monitor before this link armed into this Tracker (#19489). Does not emit a
// duplicate raise transition because Monitor already logged the initial raise.
func (t *Tracker) mergePendingConflict(
	peerIP string,
	sources map[string]*sourceRecord,
	overflow uint64,
	overflowLast time.Time,
	now time.Time,
) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.retired {
		return
	}
	if t.conflictSources == nil {
		t.conflictSources = map[string]*sourceRecord{}
	}
	if peerIP != "" {
		t.conflictPeerIP = peerIP
	}
	mergedAny := false
	for key, rec := range sources {
		if now.Sub(rec.lastSeen) > AlarmHold {
			continue
		}
		if parsed, err := net.ParseMAC(key); err == nil && macEqual(parsed, t.link.PeerMAC) {
			continue
		}
		mergedAny = true
		if cur, ok := t.conflictSources[key]; ok {
			if rec.firstSeen.Before(cur.firstSeen) {
				cur.firstSeen = rec.firstSeen
			}
			if rec.lastSeen.After(cur.lastSeen) {
				cur.lastSeen = rec.lastSeen
			}
			cur.frames += rec.frames
		} else if len(t.conflictSources) < maxTrackedMACs {
			cp := *rec
			t.conflictSources[key] = &cp
		} else {
			t.conflictOverflow += rec.frames
			if rec.lastSeen.After(t.conflictOverflowLast) {
				t.conflictOverflowLast = rec.lastSeen
			}
		}
	}
	if overflow > 0 && now.Sub(overflowLast) <= AlarmHold {
		mergedAny = true
		t.conflictOverflow += overflow
		if overflowLast.After(t.conflictOverflowLast) {
			t.conflictOverflowLast = overflowLast
		}
	}
	if mergedAny {
		t.conflictRaised = true
	}
}

// Tick expires sources older than AlarmHold and clears the alarm when none
// remain. The sampler calls it on every receive timeout.
func (t *Tracker) Tick(now time.Time) { t.tick(now, ClearHoldExpired) }

// tick is Tick with the clear reason the caller can vouch for.
func (t *Tracker) tick(now time.Time, reason string) {
	t.transitionMu.Lock()
	defer t.transitionMu.Unlock()

	t.mu.Lock()
	if t.retired {
		t.mu.Unlock()
		return
	}
	for key, rec := range t.sources {
		if now.Sub(rec.lastSeen) > AlarmHold {
			delete(t.sources, key)
		}
	}
	quiet := len(t.sources) == 0 && (t.overflow == 0 || now.Sub(t.overflowLast) > AlarmHold)
	if quiet {
		t.overflow = 0
	}
	fireTap := t.raised && quiet
	if fireTap {
		t.raised = false
	}
	fireUnstamped := t.unstampedRaised && now.Sub(t.unstampedLast) > AlarmHold
	if fireUnstamped {
		t.unstampedRaised = false
		t.unstampedDrops = 0
	}
	for key, rec := range t.conflictSources {
		if now.Sub(rec.lastSeen) > AlarmHold {
			delete(t.conflictSources, key)
		}
	}
	conflictQuiet := len(t.conflictSources) == 0 && (t.conflictOverflow == 0 || now.Sub(t.conflictOverflowLast) > AlarmHold)
	if conflictQuiet {
		t.conflictOverflow = 0
	}
	fireConflict := t.conflictRaised && conflictQuiet
	if fireConflict {
		t.conflictRaised = false
	}
	t.mu.Unlock()
	if t.onTransition != nil {
		if fireTap {
			t.onTransition(t.link, false, reason)
		}
		if fireUnstamped {
			t.onTransition(t.link, false, ClearUnstampedHoldExpired)
		}
		if fireConflict {
			t.onTransition(t.link, false, ClearConflictHoldExpired)
		}
	}
}

// Retire ends this tracker's alarm because the link it watched is gone or
// changed identity (#18751 review). A raised alarm reports its clear with
// reason, so every raise is matched by exactly one clear in the log.
func (t *Tracker) Retire(reason string) {
	t.transitionMu.Lock()
	defer t.transitionMu.Unlock()

	t.mu.Lock()
	t.retired = true
	fireTap := t.raised
	t.raised = false
	fireUnstamped := t.unstampedRaised
	t.unstampedRaised = false
	t.unstampedDrops = 0
	fireConflict := t.conflictRaised
	t.conflictRaised = false
	t.mu.Unlock()
	if t.onTransition != nil {
		if fireTap {
			t.onTransition(t.link, false, reason)
		}
		if fireUnstamped {
			t.onTransition(t.link, false, ClearUnstampedRetiredPrefix+reason)
		}
		if fireConflict {
			t.onTransition(t.link, false, ClearConflictRetiredPrefix+reason)
		}
	}
}

// Alarm returns the operator-facing alarm line, or "" when not raised.
func (t *Tracker) Alarm(now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.raised {
		return ""
	}
	return t.summaryLocked(now)
}

// UnstampedAlarm returns the operator-facing unstamped fabric-ingress drop
// alarm line, or "" when not raised (#18775).
func (t *Tracker) UnstampedAlarm(now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.unstampedRaised {
		return ""
	}
	return t.unstampedSummaryLocked(now)
}

// ConflictAlarm returns the operator-facing pinned peer-MAC conflict alarm
// line, or "" when not raised (#19489).
func (t *Tracker) ConflictAlarm(now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.conflictRaised {
		return ""
	}
	return t.conflictSummaryLocked(now)
}

func formatConflictSummary(
	linkName, parent, peerIP string,
	pinnedMAC net.HardwareAddr,
	sources map[string]*sourceRecord,
	overflow uint64,
	overflowLast time.Time,
	now time.Time,
) string {
	keys := make([]string, 0, len(sources))
	var last time.Time
	var events uint64
	for key, rec := range sources {
		keys = append(keys, key)
		if rec.lastSeen.After(last) {
			last = rec.lastSeen
		}
		events += rec.frames
	}
	if overflowLast.After(last) {
		last = overflowLast
	}
	sort.Strings(keys)
	events += overflow
	var macDesc string
	switch {
	case len(keys) > 0 && overflow > 0:
		macDesc = strings.Join(keys, ", ") + ", and more"
	case len(keys) > 0:
		macDesc = strings.Join(keys, ", ")
	default:
		macDesc = "overflow sources"
	}
	ago := now.Sub(last).Round(time.Second)
	if ago < 0 {
		ago = 0
	}
	peerLabel := "pinned fabric peer"
	if peerIP != "" {
		peerLabel = "pinned fabric peer " + peerIP
	}
	pinnedLabel := "unknown"
	if validMAC(pinnedMAC) {
		pinnedLabel = pinnedMAC.String()
	}
	label := parent
	if linkName != "" && parent != "" {
		label = fmt.Sprintf("%s (%s)", linkName, parent)
	} else if linkName != "" {
		label = linkName
	}
	return fmt.Sprintf("fabric link %s: competing MAC(s) (%s) claimed %s (pinned %s), %d event(s), last %s ago; "+
		"retaining pinned peer identity (#19489)",
		label, macDesc, peerLabel, pinnedLabel, events, ago)
}

func (t *Tracker) conflictSummaryLocked(now time.Time) string {
	return formatConflictSummary(
		t.link.Name,
		t.link.Parent,
		t.conflictPeerIP,
		t.link.PeerMAC,
		t.conflictSources,
		t.conflictOverflow,
		t.conflictOverflowLast,
		now,
	)
}

func (t *Tracker) unstampedSummaryLocked(now time.Time) string {
	ago := now.Sub(t.unstampedLast).Round(time.Second)
	if ago < 0 {
		ago = 0
	}
	return fmt.Sprintf("fabric link %s (%s): %d frame(s) from non-peer sources dropped as unstamped fabric ingress, last %s ago: "+
		"the fabric is not a private two-peer L2 segment, so the #10105 zone stamp is cloneable on it (#18775)",
		t.link.Name, t.link.Parent, t.unstampedDrops, ago)
}

func (t *Tracker) summaryLocked(now time.Time) string {
	keys := make([]string, 0, len(t.sources))
	var last time.Time
	var frames uint64
	for key, rec := range t.sources {
		keys = append(keys, key)
		if rec.lastSeen.After(last) {
			last = rec.lastSeen
		}
		frames += rec.frames
	}
	if t.overflowLast.After(last) {
		last = t.overflowLast
	}
	sort.Strings(keys)
	frames += t.overflow
	more := ""
	if t.overflow > 0 {
		more = ", and more"
	}
	ago := now.Sub(last).Round(time.Second)
	if ago < 0 {
		ago = 0
	}
	return fmt.Sprintf("fabric link %s (%s) received %d frame(s) from source MAC(s) that are neither peer's fabric MAC (%s%s), last %s ago: "+
		"the fabric is not a private two-peer L2 segment, so the #10105 zone stamp is cloneable on it (#18719)",
		t.link.Name, t.link.Parent, frames, strings.Join(keys, ", "), more, ago)
}

func macEqual(a, b net.HardwareAddr) bool {
	if len(a) != 6 || len(b) != 6 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validMAC(m net.HardwareAddr) bool {
	return len(m) == 6 && !isZeroMAC(m)
}

func isZeroMAC(m net.HardwareAddr) bool {
	for _, b := range m {
		if b != 0 {
			return false
		}
	}
	return true
}
