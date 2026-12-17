package l2announce

import (
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// OwedTiming controls the poll cadence, per-interface rate limit, and
// link-up exponential repeat schedule for owed L2 announcements (#20936).
// Defaults match Teraplane's announce_owed.go:
//   - Poll:  100ms
//   - Gap:   1s minimum between two announcements on one logical interface
//   - Steps: {0, 1s, 2s, 4s, 8s, 16s, 32s} (last step clears 30s STP learning)
type OwedTiming struct {
	Poll  time.Duration
	Gap   time.Duration
	Steps []time.Duration
}

// DefaultOwedTiming returns the production Teraplane-parity timing parameters.
func DefaultOwedTiming() OwedTiming {
	return OwedTiming{
		Poll: 100 * time.Millisecond,
		Gap:  time.Second,
		Steps: []time.Duration{
			0,
			time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			16 * time.Second,
			32 * time.Second,
		},
	}
}

// OwedLinkRef identifies one physical/VLAN egress link that a logical
// interface sends gratuitous ARP / unsolicited NA frames on (#20936).
type OwedLinkRef struct {
	Port   string // kernel netdev name (e.g. "ge-0-0-1", "ge-0-0-1.100")
	Attach string // optional bridge-member attachment identity (changing it resets link state)
	Blind  bool   // true when carrier cannot be probed: treated as always up
}

func (l OwedLinkRef) String() string {
	if l.Attach != "" {
		return l.Port + " (" + l.Attach + ")"
	}
	return l.Port
}

// OwedInterfaceCommit describes one logical interface's committed addresses
// and active egress links (#20936).
type OwedInterfaceCommit struct {
	LogicalIf    string           // logical interface name (e.g. "ge-0-0-0", "irb.100")
	IsIRB        bool             // true for bridge-domain IRB units (0-member IRB waits for first member)
	SourceMAC    net.HardwareAddr // optional 6-octet Ethernet/ARP/NDP source MAC (BVI MAC for IRB units)
	Addrs        []netip.Addr     // newly added (or newly owed) unicast addresses to announce
	CurrentAddrs []netip.Addr     // full set of currently configured unicast addresses on LogicalIf
	Links        []OwedLinkRef    // full set of egress links LogicalIf currently sends on
	// ForceRepeat marks every link in Links as newly attached / restarted even
	// if it is already up (so it gets the full {0, 1, 2, 4, 8, 16, 32}s repeat
	// schedule).
	ForceRepeat bool
	// ForceRepeatLinks marks ONLY the listed subset of Links as newly attached
	// (e.g. newly joined IRB bridge member ports) while preserving any existing
	// members' waiting/backoff state (#20936).
	ForceRepeatLinks []OwedLinkRef
}

// OwedTrackerOptions customizes OwedTracker timing, clock, and I/O seams.
type OwedTrackerOptions struct {
	Timing                  OwedTiming
	BurstCount              int
	DisableBackgroundPoller bool
	Now                     func() time.Time
	LinkUpFn                func(port string) bool
	SendGARPFn              func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	SendNAFn                func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	SendGARPWithMACFn       func(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error
	SendNAWithMACFn         func(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error
}

type owedLinkState struct {
	ref    OwedLinkRef
	step   int       // number of repeat steps delivered since the link came up
	since  time.Time // timestamp when link was observed up; zero while down
	waited bool      // true if we waited for this link to come up
}

type owedEntry struct {
	logicalIf    string
	isIRB        bool
	sourceMAC    net.HardwareAddr
	addrs        []netip.Addr
	currentAddrs []netip.Addr
	links        []owedLinkState
	last         time.Time
}

// OwedTracker tracks owed gratuitous ARP and unsolicited IPv6 Neighbor
// Advertisement deliveries across interface address commits, link-up
// transitions, and newly added IRB bridge-domain member ports (#20936).
type OwedTracker struct {
	mu                sync.Mutex
	timing            OwedTiming
	burstCount        int
	disablePoll       bool
	nowFn             func() time.Time
	linkUpFn          func(port string) bool
	sendGARPFn        func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	sendNAFn          func(iface string, ip net.IP, count int, stillValid BurstStillValid) error
	sendGARPWithMACFn func(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error
	sendNAWithMACFn   func(iface string, ip net.IP, srcMAC net.HardwareAddr, count int, stillValid BurstStillValid) error
	owed              map[string]*owedEntry
	known             map[string]OwedInterfaceCommit
	polling           bool
	stopCh            chan struct{}
	pollerDoneCh      chan struct{}
	closed            atomic.Bool
}

// NewOwedTracker constructs an OwedTracker with production defaults for any
// unset option.
func NewOwedTracker(opts OwedTrackerOptions) *OwedTracker {
	tm := opts.Timing
	def := DefaultOwedTiming()
	if tm.Poll <= 0 {
		tm.Poll = def.Poll
	}
	if tm.Gap <= 0 {
		tm.Gap = def.Gap
	}
	if len(tm.Steps) == 0 {
		tm.Steps = def.Steps
	}
	burst := opts.BurstCount
	if burst <= 0 {
		burst = 1
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	linkUpFn := opts.LinkUpFn
	if linkUpFn == nil {
		linkUpFn = defaultOwedLinkUp
	}
	sendGARPFn := opts.SendGARPFn
	if sendGARPFn == nil {
		sendGARPFn = SendGratuitousARPBurstGated
	}
	sendNAFn := opts.SendNAFn
	if sendNAFn == nil {
		sendNAFn = SendGratuitousIPv6BurstGated
	}
	sendGARPWithMACFn := opts.SendGARPWithMACFn
	if sendGARPWithMACFn == nil {
		sendGARPWithMACFn = SendGratuitousARPBurstGatedWithMAC
	}
	sendNAWithMACFn := opts.SendNAWithMACFn
	if sendNAWithMACFn == nil {
		sendNAWithMACFn = SendGratuitousIPv6BurstGatedWithMAC
	}
	return &OwedTracker{
		timing:            tm,
		burstCount:        burst,
		disablePoll:       opts.DisableBackgroundPoller,
		nowFn:             nowFn,
		linkUpFn:          linkUpFn,
		sendGARPFn:        sendGARPFn,
		sendNAFn:          sendNAFn,
		sendGARPWithMACFn: sendGARPWithMACFn,
		sendNAWithMACFn:   sendNAWithMACFn,
		owed:              make(map[string]*owedEntry),
		known:             make(map[string]OwedInterfaceCommit),
	}
}

func defaultOwedLinkUp(port string) bool {
	ifi, err := net.InterfaceByName(port)
	if err != nil {
		return false
	}
	return ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagRunning != 0
}

func (t *OwedTracker) linkIsUp(ref OwedLinkRef) bool {
	if ref.Blind {
		return true
	}
	return t.linkUpFn(ref.Port)
}

func (t *OwedTracker) stillValid() bool {
	return !t.closed.Load()
}

// Close stops any active background poller and clears pending debt.
func (t *OwedTracker) Close() {
	t.closed.Store(true)
	t.mu.Lock()
	stopCh := t.stopCh
	doneCh := t.pollerDoneCh
	t.polling = false
	t.stopCh = nil
	t.pollerDoneCh = nil
	clear(t.owed)
	clear(t.known)
	t.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}

// PendingCount returns how many logical interfaces currently owe announcements.
func (t *OwedTracker) PendingCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.owed)
}

// RecordCommit ingests newly committed interface address additions (and/or
// newly joined IRB bridge members) and immediately announces on up links while
// scheduling owed repeats for down, restarted, or newly attached links (#20936).
func (t *OwedTracker) RecordCommit(commits []OwedInterfaceCommit, restarted bool) int {
	if t.closed.Load() {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFn()
	if restarted {
		for _, o := range t.owed {
			for i := range o.links {
				o.links[i].step = 0
				o.links[i].since = time.Time{}
			}
		}
	}

	sentTotal := 0
	for _, c := range commits {
		if c.LogicalIf == "" || len(c.Addrs) == 0 {
			continue
		}
		o, exists := t.owed[c.LogicalIf]
		fresh := !exists
		if fresh {
			o = &owedEntry{
				logicalIf: c.LogicalIf,
				isIRB:     c.IsIRB,
			}
			t.owed[c.LogicalIf] = o
		} else {
			o.isIRB = c.IsIRB
		}
		if len(c.SourceMAC) == 6 {
			o.sourceMAC = slices.Clone(c.SourceMAC)
		} else if c.SourceMAC == nil && !c.IsIRB {
			o.sourceMAC = nil
		}
		o.addrs = mergeOwedAddrs(o.addrs, c.Addrs)
		if len(c.CurrentAddrs) > 0 {
			o.currentAddrs = dedupeOwedAddrs(c.CurrentAddrs)
		} else {
			o.currentAddrs = mergeOwedAddrs(o.currentAddrs, c.Addrs)
		}
		o.relink(c.Links, o.currentAddrs, true)

		// Record latest known interface metadata so future carrier link-up
		// events can re-arm announcements even after commit debt completes.
		t.known[c.LogicalIf] = OwedInterfaceCommit{
			LogicalIf:    c.LogicalIf,
			IsIRB:        c.IsIRB,
			SourceMAC:    slices.Clone(o.sourceMAC),
			CurrentAddrs: append([]netip.Addr(nil), o.currentAddrs...),
			Links:        append([]OwedLinkRef(nil), c.Links...),
		}

		forceSet := make(map[OwedLinkRef]struct{}, len(c.ForceRepeatLinks))
		for _, ref := range c.ForceRepeatLinks {
			forceSet[ref] = struct{}{}
		}
		subsetOnly := len(forceSet) > 0 && !c.ForceRepeat && !restarted

		// Inspect links BEFORE sending so a link that flaps down mid-send
		// stays owed rather than being falsely marked delivered.
		var upPorts []string
		var waits []string
		sendAll := restarted || c.ForceRepeat || len(forceSet) > 0
		for i := range o.links {
			l := &o.links[i]
			_, inForceSubset := forceSet[l.ref]
			if subsetOnly && !inForceSubset {
				// Preserve existing link's waiting/backoff state untouched (#20936).
				// If fresh entry, non-new links are already satisfied.
				if fresh {
					l.step = len(t.timing.Steps)
				}
				continue
			}
			if !t.linkIsUp(l.ref) {
				l.step = 0
				l.since = time.Time{}
				l.waited = true
				waits = append(waits, l.ref.String())
				continue
			}
			upPorts = append(upPorts, l.ref.Port)
			switch {
			case restarted || c.ForceRepeat || inForceSubset || (!fresh && l.step == 0):
				sendAll = true
				l.since = now
				l.step = 1
			case fresh:
				l.step = len(t.timing.Steps)
			}
		}

		if len(upPorts) > 0 {
			addrsToSend := c.Addrs
			if sendAll {
				addrsToSend = o.addrs
				o.last = now
			}
			sentTotal += t.emitOnPorts(upPorts, o.sourceMAC, addrsToSend)
		}
		if len(o.addrs) > 0 {
			switch {
			case len(o.links) == 0 && o.isIRB:
				slog.Info("l2announce: announcement waits for bridge-domain member (#20936)",
					"interface", o.logicalIf, "addresses", formatOwedAddrs(o.addrs))
			case len(waits) > 0:
				slog.Info("l2announce: announcement waits for link-up (#20936)",
					"interface", o.logicalIf, "addresses", formatOwedAddrs(o.addrs), "links", strings.Join(waits, "; "))
			}
		}
	}

	t.pruneCompletedLocked()
	t.ensurePollerLocked()
	return sentTotal
}

// ReconcileState updates current configured addresses, source MACs, and links
// for all configured interfaces so removed addresses drop debt and future
// netlink link-up events know what addresses to re-announce (#20936).
func (t *OwedTracker) ReconcileState(snapshots []OwedInterfaceCommit) {
	if t.closed.Load() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	byIf := make(map[string]OwedInterfaceCommit, len(snapshots))
	for _, s := range snapshots {
		if s.LogicalIf != "" {
			byIf[s.LogicalIf] = OwedInterfaceCommit{
				LogicalIf:    s.LogicalIf,
				IsIRB:        s.IsIRB,
				SourceMAC:    slices.Clone(s.SourceMAC),
				CurrentAddrs: dedupeOwedAddrs(s.CurrentAddrs),
				Links:        append([]OwedLinkRef(nil), s.Links...),
			}
		}
	}
	t.known = byIf

	if len(t.owed) == 0 {
		return
	}
	for lif, o := range t.owed {
		snap, ok := byIf[lif]
		if !ok {
			o.addrs = nil
			continue
		}
		o.isIRB = snap.IsIRB
		o.sourceMAC = slices.Clone(snap.SourceMAC)
		o.currentAddrs = snap.CurrentAddrs
		o.relink(snap.Links, o.currentAddrs, true)
	}
	t.pruneCompletedLocked()
}

// NotifyLinkUp re-arms owed GARP/unsolicited-NA delivery for every configured
// logical interface (including IRB bridge domains) that sends over `port` when
// `port` transitions down -> up (#20936). Interfaces that were UP at commit
// time and completed their initial delivery are re-armed for the full
// {0, 1s, 2s, 4s, 8s, 16s, 32s} link-up repeat schedule.
func (t *OwedTracker) NotifyLinkUp(port string) int {
	if t.closed.Load() || port == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFn()
	matchedKeys := make([]string, 0)
	for lif, snap := range t.known {
		if len(snap.CurrentAddrs) == 0 {
			continue
		}
		for _, l := range snap.Links {
			if l.Port == port {
				matchedKeys = append(matchedKeys, lif)
				break
			}
		}
	}
	if len(matchedKeys) == 0 {
		return 0
	}
	sort.Strings(matchedKeys)

	sentTotal := 0
	steps := t.timing.Steps
	for _, lif := range matchedKeys {
		snap := t.known[lif]
		o, exists := t.owed[lif]
		if !exists {
			o = &owedEntry{
				logicalIf:    lif,
				isIRB:        snap.IsIRB,
				sourceMAC:    slices.Clone(snap.SourceMAC),
				addrs:        append([]netip.Addr(nil), snap.CurrentAddrs...),
				currentAddrs: append([]netip.Addr(nil), snap.CurrentAddrs...),
			}
			o.relink(snap.Links, o.currentAddrs, true)
			// Only the link that just came up needs the repeat schedule;
			// other links that stayed up are already satisfied.
			for i := range o.links {
				if o.links[i].ref.Port != port {
					o.links[i].step = len(steps)
				}
			}
			t.owed[lif] = o
		} else {
			o.addrs = mergeOwedAddrs(o.addrs, snap.CurrentAddrs)
			o.relink(snap.Links, snap.CurrentAddrs, true)
		}

		var upPorts []string
		for i := range o.links {
			l := &o.links[i]
			if l.ref.Port != port {
				continue
			}
			l.step = 0
			l.since = now
			l.waited = false
			upPorts = append(upPorts, l.ref.Port)
		}
		if len(upPorts) == 0 {
			continue
		}
		if o.last.IsZero() || now.Sub(o.last) >= t.timing.Gap {
			sentTotal += t.emitOnPorts(upPorts, o.sourceMAC, o.addrs)
			o.last = now
			for i := range o.links {
				if o.links[i].ref.Port == port {
					o.links[i].step = 1
				}
			}
		}
	}

	t.pruneCompletedLocked()
	t.ensurePollerLocked()
	return sentTotal
}

// Tick evaluates all owed entries at timestamp `now` and emits any due
// gratuitous ARP / unsolicited NA frames respecting the per-interface Gap rate
// limit. Returns the number of (port, address) announcements emitted.
func (t *OwedTracker) Tick(now time.Time) int {
	if t.closed.Load() {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.tickLocked(now)
}

func (t *OwedTracker) tickLocked(now time.Time) int {
	if len(t.owed) == 0 {
		return 0
	}
	keys := make([]string, 0, len(t.owed))
	for k := range t.owed {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	steps := t.timing.Steps
	sentTotal := 0
	for _, k := range keys {
		o := t.owed[k]
		if o == nil || len(o.addrs) == 0 {
			continue
		}
		var duePorts []string
		for i := range o.links {
			l := &o.links[i]
			switch {
			case l.step >= len(steps):
				continue
			case !t.linkIsUp(l.ref):
				// Flap down before completing all steps -> restart from step 0 when back up.
				l.step = 0
				l.since = time.Time{}
				continue
			case l.since.IsZero():
				l.since = now
			}
			if !now.Before(l.since.Add(steps[l.step])) {
				duePorts = append(duePorts, l.ref.Port)
			}
		}
		if len(duePorts) == 0 {
			continue
		}
		if !o.last.IsZero() && now.Sub(o.last) < t.timing.Gap {
			continue
		}

		sentTotal += t.emitOnPorts(duePorts, o.sourceMAC, o.addrs)
		o.last = now
		for i := range o.links {
			l := &o.links[i]
			if l.since.IsZero() {
				continue
			}
			for l.step < len(steps) && !now.Before(l.since.Add(steps[l.step])) {
				l.step++
			}
			if l.waited {
				l.waited = false
				slog.Info("l2announce: announced on link-up (#20936)",
					"interface", o.logicalIf, "addresses", formatOwedAddrs(o.addrs), "link", l.ref.String())
			}
		}
	}

	t.pruneCompletedLocked()
	return sentTotal
}

func (t *OwedTracker) emitOnPorts(ports []string, srcMAC net.HardwareAddr, addrs []netip.Addr) int {
	if len(ports) == 0 || len(addrs) == 0 {
		return 0
	}
	seenPorts := make(map[string]struct{}, len(ports))
	hasMAC := len(srcMAC) == 6
	sent := 0
	for _, port := range ports {
		if port == "" {
			continue
		}
		if _, dup := seenPorts[port]; dup {
			continue
		}
		seenPorts[port] = struct{}{}
		for _, a := range addrs {
			if !a.IsValid() {
				continue
			}
			a = a.Unmap()
			if a.Is4() {
				ip4 := net.IP(a.AsSlice())
				var err error
				if hasMAC {
					err = t.sendGARPWithMACFn(port, ip4, srcMAC, t.burstCount, t.stillValid)
				} else {
					err = t.sendGARPFn(port, ip4, t.burstCount, t.stillValid)
				}
				if err == nil {
					sent++
				} else {
					slog.Debug("l2announce: owed GARP send error", "port", port, "ip", a.String(), "err", err)
				}
			} else {
				ip6 := net.IP(a.AsSlice())
				var err error
				if hasMAC {
					err = t.sendNAWithMACFn(port, ip6, srcMAC, t.burstCount, t.stillValid)
				} else {
					err = t.sendNAFn(port, ip6, t.burstCount, t.stillValid)
				}
				if err == nil {
					sent++
				} else {
					slog.Debug("l2announce: owed NA send error", "port", port, "ip", a.String(), "err", err)
				}
			}
		}
	}
	return sent
}

func (t *OwedTracker) pruneCompletedLocked() {
	steps := len(t.timing.Steps)
	for lif, o := range t.owed {
		if o.over(steps) {
			delete(t.owed, lif)
		}
	}
}

func (t *OwedTracker) ensurePollerLocked() {
	if t.disablePoll || t.closed.Load() || len(t.owed) == 0 || t.polling {
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	t.polling = true
	t.stopCh = stopCh
	t.pollerDoneCh = doneCh
	go t.runPoller(stopCh, doneCh)
}

func (t *OwedTracker) runPoller(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(t.timing.Poll)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			t.mu.Lock()
			if t.closed.Load() {
				t.polling = false
				t.mu.Unlock()
				return
			}
			t.tickLocked(t.nowFn())
			if len(t.owed) == 0 {
				t.polling = false
				t.stopCh = nil
				t.pollerDoneCh = nil
				t.mu.Unlock()
				return
			}
			t.mu.Unlock()
		}
	}
}

func (o *owedEntry) relink(desiredLinks []OwedLinkRef, currentAddrs []netip.Addr, filterAddrs bool) {
	sortedLinks := append([]OwedLinkRef(nil), desiredLinks...)
	sort.Slice(sortedLinks, func(i, j int) bool {
		if sortedLinks[i].Port != sortedLinks[j].Port {
			return sortedLinks[i].Port < sortedLinks[j].Port
		}
		return sortedLinks[i].Attach < sortedLinks[j].Attach
	})
	nextLinks := make([]owedLinkState, 0, len(sortedLinks))
	for _, ref := range sortedLinks {
		if ref.Port == "" {
			continue
		}
		state := owedLinkState{ref: ref}
		if idx := slices.IndexFunc(o.links, func(x owedLinkState) bool { return x.ref == ref }); idx >= 0 {
			state = o.links[idx]
		}
		nextLinks = append(nextLinks, state)
	}
	o.links = nextLinks

	if filterAddrs {
		o.addrs = slices.DeleteFunc(o.addrs, func(a netip.Addr) bool {
			return !slices.Contains(currentAddrs, a)
		})
	}
}

func (o *owedEntry) over(steps int) bool {
	if len(o.addrs) == 0 {
		return true
	}
	if len(o.links) == 0 {
		return !o.isIRB
	}
	for _, l := range o.links {
		if l.step < steps {
			return false
		}
	}
	return true
}

func dedupeOwedAddrs(in []netip.Addr) []netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(in))
	for _, a := range in {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func mergeOwedAddrs(have, more []netip.Addr) []netip.Addr {
	out := append([]netip.Addr(nil), have...)
	for _, a := range more {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func formatOwedAddrs(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, " ")
}
