package vrrp

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
)

// VRRPState represents the VRRPv3 state machine state.
type VRRPState int

const (
	StateInitialize VRRPState = iota
	StateBackup
	StateMaster
)

// addressOwnerPriority is the VRRP priority reserved for the IP address owner
// (RFC 5798 §5.2.4). An instance configured with this priority owns the virtual
// address and, per RFC 5798 §6.1, MUST preempt a lower-priority master
// "irrespective of the setting of" the preempt flag — the owner always reclaims
// mastership. See getPreempt / shouldPreemptObservedMaster (owner-preempt), and
// getPriority (track.go — the owner is also exempt from track-down demotion).
const addressOwnerPriority = 255

// minLearnedMasterAdverInterval is the absolute lower bound applied to a
// Master_Adver_Interval learned from a peer advertisement (admitAndRecord,
// #4548). It matches the schema minimum for `chassis cluster
// reth-advertise-interval` (10 ms; pkg/config/schema_chassis.go) — the smallest
// cadence the system will ever legitimately run at. It is only the backstop for
// the degenerate case where the local configured interval is somehow unset; the
// primary floor is the node's own configured advertise interval (see
// masterAdverFloor). RFC 5798 §6.1/§6.4.2 requires a BACKUP to time its master
// out on the master's advertised cadence, but a buggy or misconfigured peer that
// advertises Max Adver Int=1 (10 ms) must not be allowed to drive a 30 ms RETH
// node's Master_Down_Interval down to ~30 ms and flap mastership on ordinary
// scheduling/network jitter.
const minLearnedMasterAdverInterval = 10 * time.Millisecond

func (s VRRPState) String() string {
	switch s {
	case StateInitialize:
		return "INIT"
	case StateBackup:
		return "BACKUP"
	case StateMaster:
		return "MASTER"
	default:
		return "UNKNOWN"
	}
}

// VRRPEvent is emitted when a VRRP instance changes state.
type VRRPEvent struct {
	Interface string
	Family    string
	GroupID   int
	State     VRRPState
	VIPs      []string
	// EffectivePriority is the priority this instance would advertise
	// now — the configured priority after interface-tracking demotion
	// (#15213 A25-04). The configured value alone is a diagnostic lie
	// while the tracked interface is down (a MASTER displaying 100
	// while advertising 50), so structured consumers carry both.
	EffectivePriority int
	// TrackDown reports that interface tracking is currently demoting
	// this instance (#15213 A25-04).
	TrackDown         bool
	VIPDiverged       bool
	VIPUpdateFailures uint64
	AdvertTXFailures  uint64
	LastAdvertTXError string
}

// deafMasterDownInterval is the floor of the master-down interval used while
// this node is NOT preempting and has heard no peer advertisement — the window
// in which it cannot yet distinguish "there is no master" from "I am not
// listening yet". The interval actually armed is max(deafMasterDownInterval,
// masterDownInterval()) (deafShieldInterval, #16768): the shield may only
// lengthen the RFC 5798 §6.1 horizon, never replace it with a shorter one.
//
// A BACKUP promotes when the master-down timer expires, and that arm is
// deliberately ungated by `preempt` (RFC 5798: preempt governs displacing a
// master you can HEAR, not filling an apparent vacancy). So during any window
// where this node is deaf, the ~97ms timer that a 30ms RETH advertise interval
// produces is the only thing standing between a healthy peer and a second
// MASTER claiming its VIPs.
//
// TWO such windows exist and both are now covered:
//
//   - process start, before the AF_PACKET receiver is capturing (the original
//     mitigation, in run());
//   - sync-hold release (#7579), which fires as bulk session sync completes —
//     when a just-rebooted node is installing synced sessions and about to do
//     VIP work, so a ~97ms scheduling gap on the receiver is unremarkable.
//
// Self-limiting in both: handleBackupRx resets the timer to the normal short
// interval on the FIRST advert received, so this interval only ever applies
// while nothing has been heard.
const deafMasterDownInterval = 3 * time.Second

// vrrpInstance is a per-VRRP-group state machine goroutine.
type vrrpInstance struct {
	mu               sync.RWMutex
	cfg              Instance
	desiredPreempt   bool // configured preempt value (may differ from cfg.Preempt during sync hold)
	forcePreemptOnce bool // one-shot preempt override from ForceRGMaster (auto-cleared after use)
	// kernelUpgradeHold (#14404): atomic mirror of Manager.kernelUpgradeHold
	// for RETH instances; becomeMaster refuses while set. Atomic so the
	// run-loop reads it without vi.mu (becomeMaster already takes vipMu).
	kernelUpgradeHold atomic.Bool
	// kernelHoldRefusalLogged (#15213 A25-03): the current kernel-upgrade
	// hold episode has already emitted its one INFO refusal from
	// becomeMaster. Set on the first refusal, cleared when the hold is
	// cleared (setKernelUpgradeHold(false)), so a re-armed hold logs
	// INFO once again. Atomic like kernelUpgradeHold.
	kernelHoldRefusalLogged atomic.Bool
	// resignMu guards the pending forced-resignation state (#15213
	// A25-06). ResignRG stashes priority 0 in resignPriority and sets
	// resignPending instead of overwriting cfg.Priority, so the routine
	// MASTER advert path (getPriority, driven by advertTimer) keeps
	// advertising the pre-resign priority until becomeBackup completes.
	// becomeBackup applies the stashed 0 in two phases: extraction under
	// this lock, installation under mu with a resignEpoch re-check
	// (#17859). A dedicated mutex (not vi.mu/cfg) because the run loop's
	// advert path reads it without wanting cfg, and ResignRG/becomeBackup
	// must apply the transition atomically with respect to that reader.
	resignMu       sync.Mutex
	resignPending  bool
	resignPriority int
	// resignEpoch counts discards of the pending-resignation stash,
	// guarded by resignMu (#17859). extractPendingResign snapshots it;
	// commitPendingResign re-checks it under mu and drops the extracted
	// value when a discard landed in between, so a cluster-authoritative
	// priority restore is never overwritten by a stale extraction.
	resignEpoch uint64
	// skipNextPreemptHold makes the next masterDownTimer expiry promote
	// immediately, bypassing the preempt hold-time (#2850). Set when the
	// master resigns (priority-0) so a graceful, planned failover is never
	// delayed by the hold-time — there is no live master to blackhole.
	// One-shot: cleared by the masterDownTimer.C handler. Guarded by mu.
	skipNextPreemptHold bool

	// preemptHoldArmed tracks whether the preempt hold-time countdown (#2850)
	// is currently running (#2900). It is set when stepBackup arms the
	// preemptHoldTimer and cleared whenever the timer is stopped or fires. A
	// config update arriving during the hold window (updateConfigHeld → the
	// configUpdatedCh case in stepBackup) reads this flag to decide whether an
	// in-flight hold must be torn down because the new config no longer
	// warrants it (preempt disabled, priority demoted, or hold-time changed).
	// Mutated only by the run-loop goroutine (arm/disarm helpers); read under
	// mu so a future cross-goroutine reader stays race-clean. Guarded by mu.
	preemptHoldArmed bool

	// preemptHoldArmedAt is when the current hold was armed (run-loop
	// goroutine, under mu alongside preemptHoldArmed). #15689: a config
	// update that does not invalidate the hold must preserve the elapsed
	// countdown rather than restart it; the expiry re-validation at
	// preemptHoldTimer.C remains the safety net.
	preemptHoldArmedAt time.Time

	// pendingConfigChange is the accumulated before/after snapshot of the
	// updateConfigHeld calls that signalled configUpdatedCh and have not
	// yet been consumed by the run loop (#15689, #15920). Set under mu by
	// updateConfigHeld BEFORE the channel send, consumed (taken) under mu
	// by the run loop's configUpdatedCh handlers. It lets StateMaster
	// decide whether an immediate advert is warranted (AdvertiseInterval
	// or effective priority changed) and lets stepBackup distinguish an
	// invalidating hold edit (PreemptHoldTime changed / premise lost) from
	// an unrelated edit that must preserve the armed countdown. Because
	// configUpdatedCh has capacity one, several updates can coalesce into
	// a single consumption: the pending record keeps the OLDEST
	// unconsumed baseline for every field and the NEWEST desired value,
	// so a first update that changed a timer-relevant field followed by
	// an unrelated second update (e.g. GARPCount) still reads as a change
	// against the configuration under which the running timer was armed,
	// while a change-then-revert sequence nets to no change.
	//
	// A timer can also be (re)armed from an intermediate cfg before the
	// token is consumed (advertTimer.C, masterDownTimer.C arming a
	// preempt hold, handleBackupRx, transitions). The arm helpers
	// (armAdvertTimer/armMasterDownTimer/armMasterDownSafetyTimer/
	// armPreemptHold) re-baseline
	// the pending record's old* fields to the cfg they armed under,
	// atomically with the arm, so a later revert that nets old==new
	// can only suppress the config handler's correction when the live
	// timers genuinely are armed under the final cfg. Gap 1 (#15929)
	// narrows oldAdvertiseMS further in the MASTER advert consumer:
	// only the interval the last wire advert actually carried
	// (wireAdvertIntervalMS) may cancel an interval-GROWTH correction
	// (#15929); an arm alone no longer cancels it. See
	// decideMasterConfigAdvert.
	pendingConfigChange configChange15689

	trackDown bool   // tracked interface (cfg.TrackInterface) is down (#1814); guarded by mu
	trackGen  uint64 // monotonic generation bumped on tracked-interface changes/seeds (#19897); guarded by mu
	vrrpParityState20933

	// Last-seen accepted master advertisement (#2082). Recorded by
	// handleBackupRx / handleMasterRx only for an advert accepted as the
	// current master (#14706 — see admitAndRecord), and read by
	// shouldPreemptObservedMaster to gate the non-force sync-hold preempt
	// shortcut on a strictly-higher effective priority (RFC 5798 §6.4.2).
	// Both writers and the gate reader run in the run-loop goroutine, so
	// they are already serialized with respect to each other; mu makes
	// the writes/reads race-clean for any future cross-goroutine reader.
	// Priority-0 (resignation) adverts are NOT recorded — post-resign
	// takeover flows through the ungated masterDownTimer path. Guarded
	// by mu.
	lastMasterPriority int       // last non-zero peer advert priority
	lastMasterSeen     time.Time // when lastMasterPriority was recorded
	// lastMasterIPv4 / lastMasterIPv6 store the learned accepted-master
	// source per family — the currently-known master identity the #10719
	// detector compares against. They are recorded by admitAndRecord
	// alongside lastMasterPriority/lastMasterSeen for accepted adverts
	// only (#14706); the Known flags distinguish cold start. Two
	// fixed-size slots, not one, because a dual-stack instance hears its
	// master from two UNRELATED sources (v4 from getLocalIP, v6 from the
	// link-local) — a single slot would flip-flop and misreport every
	// legitimate cross-family advert as unknown. Priority-0 adverts are
	// NOT recorded (same early return as the priority), so a resignation
	// never overwrites the identity it is resigning FROM. Guarded by mu.
	lastMasterIPv4      [4]byte
	lastMasterIPv4Known bool
	lastMasterIPv6      [16]byte
	lastMasterIPv6Known bool

	// masterAdverInterval is the advertisement interval LEARNED from the
	// current master's advertisement — RFC 5798 §6.1/§6.4.2 Master_Adver_Interval
	// — derived from the received advert's Max Adver Int field (centiseconds on
	// the wire, 10 ms units, converted to a Duration). A BACKUP must compute its
	// Master_Down_Interval + Skew_Time from the MASTER's advertised cadence, NOT
	// its own locally-configured cfg.AdvertiseInterval: when the master and
	// backup are configured with different intervals (a rolling change or a
	// misconfig), timing the master out on the local interval fails over too
	// early (shorter local interval → flapping) or too late (longer → traffic
	// loss). Recorded by admitAndRecord for accepted non-zero-priority
	// adverts only (#14706), alongside lastMasterPriority/lastMasterSeen.
	// 0 = none learned yet (cold-start / pre-first-advert), in which case
	// the local interval is the fallback. Guarded by mu.
	masterAdverInterval time.Duration

	// wireAdvertIntervalMS is the AdvertiseInterval (ms) the most recent
	// sendAdvert actually put on the wire in its MaxAdvertInt field —
	// the cadence peers have LEARNED from us (#15929 gap 1). Recorded
	// inside sendAdvert from its own interval snapshot, so even a
	// commit landing mid-send cannot make it name an interval the peer
	// never saw. 0 = no advert sent yet. Guarded by mu; read by the
	// MASTER config consumer (decideMasterConfigAdvert).
	wireAdvertIntervalMS int
	// sendSeq counts sendAdvert calls that emitted at least one family
	// packet (#15961 review). Callers snapshot it before their send
	// and pass it to noteAdvertPrioritySeq: a note whose seq is older
	// than the newest already noted is dropped, so a paused caller
	// cannot rewind the pending priority baseline past a newer send's
	// basis. Guarded by mu; advanced inside sendAdvert.
	sendSeq uint64
	// lastNotedSendSeq is the newest sendSeq already baselined via
	// noteAdvertPriority*. Guarded by mu.
	lastNotedSendSeq uint64
	state            VRRPState
	iface            *net.Interface
	eventCh          chan<- VRRPEvent

	// localIP / localIPv6 are our IPv4 address (for filtering self-sent
	// adverts) and our link-local IPv6 address (source for IPv6 VRRP
	// adverts). They are resolved once at openSocket() time, BEFORE any
	// goroutine is started — but that resolution can come back empty (no
	// IPv4 address assigned yet, or IPv6 DAD still running). In that case
	// sendPacket()/sendPacketIPv6() perform a one-shot lazy resolve from
	// the run-loop goroutine. Meanwhile the receiver goroutines
	// (receiver/receiverIPv6/parseAfPacketIPv4/parseAfPacketIPv6) read
	// these fields to filter self-sent packets. The lazy-resolve write
	// thus races the receiver reads (#2258), so the fields are
	// atomic.Pointer[net.IP] accessed only via getLocalIP/setLocalIP and
	// getLocalIPv6/setLocalIPv6. A nil pointer means unresolved; the
	// resolve semantics are preserved (the address still becomes available
	// once resolvable). Mirrors the lastDropWarn atomic pattern (#2225).
	localIP   atomic.Pointer[net.IP] // our IPv4 address on this interface
	localIPv6 atomic.Pointer[net.IP] // our link-local IPv6 address

	// #7334: the receive-path self-frame check's address SETS. See
	// isLocalAddr (instance_addr.go) for why these differ from the send
	// sources above and why an unresolved set fails OPEN.
	localAddrSet   atomic.Pointer[[]string]
	localAddrSetV6 atomic.Pointer[[]string]

	// Per-instance raw sockets. socketMu protects runtime addition of a family
	// socket when a day-2 VIP update introduces that family (#10780); readers
	// snapshot the fields before use, and stop closes descriptors under the
	// same lock. Initial construction remains single-threaded before run().
	socketMu sync.RWMutex
	conn     net.PacketConn
	rawConn  *ipv4.RawConn

	// IPv6 raw socket for sending VRRPv3 advertisements.
	ipv6Conn net.PacketConn
	ipv6FD   int // raw fd for setsockopt operations (no dynamic rebind)

	ipv4ReceiverStarted atomic.Bool
	ipv6ReceiverStarted atomic.Bool

	// ipv6Send is the seam used by sendPacketIPv6 to write an IPv6 advert
	// with an explicit IPV6_PKTINFO control message. The control message
	// pins the OUTER IPv6 source to the same link-local address the
	// pseudo-header checksum was computed over (#2644). Without it the
	// kernel performs independent RFC 6724 source selection on the
	// wildcard-bound (`::`) socket; with more than one link-local on the
	// interface it can pick a different source than the checksum used, so
	// the receiver's pseudo-header checksum mismatches and the advert is
	// silently dropped -> dual-master split-brain. Defaults to a wrapper
	// over ipv6.NewPacketConn(ipv6Conn).WriteTo; overridden in tests to
	// capture the control message.
	ipv6Send func(data []byte, cm *ipv6.ControlMessage, dst net.Addr) error

	// ipv6Recv is the seam used by receiverIPv6 to read an IPv6 advert together
	// with its arrival interface and IPv6 hop limit (the per-packet control
	// message). It returns the byte count, the arrival ifindex (0 if the
	// platform did not report one), the received hop limit (0 if the platform
	// did not report one), and the source address. Production leaves it nil and
	// receiverIPv6 lazily builds a wrapper over ipv6.NewPacketConn(ipv6Conn)
	// with FlagInterface and FlagHopLimit enabled; tests override it to inject
	// synthetic adverts with a chosen arrival ifindex and hop limit (the #2886
	// cross-VLAN filter seam and the GTSM hop-limit gate). Capturing the arrival
	// ifindex is required because the IPv6 raw socket on a VLAN sub-interface is
	// wildcard-bound (no SO_BINDTODEVICE — see manager.go), so the kernel fans a
	// proto-112 frame out to every sibling-VLAN socket; the VRID/hop-limit/self
	// gates alone let same-VRID siblings cross-process (#2886). Capturing the
	// hop limit is required to enforce RFC 5798 §5.1.2.3 (hop limit MUST be 255)
	// — the kernel strips the IPv6 header on a raw ip6:112 socket, so the value
	// is only reachable via the IPV6_RECVHOPLIMIT control message (#4549 F8).
	ipv6Recv func(buf []byte) (n int, ifindex int, hopLimit int, src net.Addr, err error)

	// AF_PACKET socket for receiving on VLAN sub-interfaces.
	// Raw IP sockets don't reliably receive multicast on VLAN
	// sub-interfaces (kernel limitation). AF_PACKET captures at
	// the link layer and works correctly. -1 means not used.
	afPacketFD int

	preemptNowCh    chan struct{} // signals coordinated preemption from ReleaseSyncHold
	resignCh        chan struct{} // signals forced resignation (manual failover)
	configUpdatedCh chan struct{} // signals updateConfigHeld mutated cfg (#2900 hold re-validate)
	mtuStateCh      chan struct{} // signals out-of-band MTU demotion or recovery (#19453)

	rxCh         chan *VRRPPacket
	stopCh       chan struct{}
	stopped      chan struct{}
	reconcileWG  sync.WaitGroup   // joins async BACKUP stale-VIP removal retries (#20697)
	afPacketWG   sync.WaitGroup   // joins receiverAfPacket before closing afPacketFD (#20899)
	afPacketWake afPacketWakePipe // deterministic wakeup pipe for receiverAfPacket stop() (#20899)

	// RX backpressure counters (atomic).
	rxDrops       atomic.Uint64 // packets dropped due to full rxCh
	rxReceived    atomic.Uint64 // total packets delivered to rxCh
	rxTruncated   atomic.Uint64 // frames dropped due to MSG_TRUNC (#19453)
	lastTruncWarn atomic.Int64  // Unix nanos of last truncation warning (#19453)
	// lastDropWarn is the Unix-nanos timestamp of the last drop warning we
	// logged (rate-limited). It is an atomic.Int64 because warnRXDrop is
	// called concurrently from both receiver() and receiverIPv6() on the
	// AF_PACKET-fallback path (#2225); a plain time.Time would be a data
	// race. Mirrors the lastGARPTime atomic pattern below.
	lastDropWarn atomic.Int64
	// unrecognizedMasterAdverts counts priority-0 resignation and priority-255
	// owner adverts whose source does not match the last nonzero-priority source
	// learned for that family (#10719). The VRRP wire carries no authentication
	// (RFC 5798 removed it), so this is an unknown-source signal, not proof of
	// spoofing. Exposed via RXDropStats as
	// "<key>/unrecognized_master_adverts". Atomic for lock-free status readers.
	unrecognizedMasterAdverts atomic.Uint64
	// lastUnknownMasterWarn is the Unix-nanos timestamp of the last
	// unknown-source priority-0/255 warning (#10719). Same once-per-10s
	// CompareAndSwap dampener as lastDropWarn (#2225): the counter above
	// advances per advert, the log line at most once per interval.
	lastUnknownMasterWarn atomic.Int64
	txStats               vrrpAdvertTXStats

	// GARP suppression for strict-vip-ownership mode.
	suppressGARP     atomic.Bool   // when true, becomeMaster() skips GARP/NA
	garpEpoch        atomic.Uint64 // ownership tenure, MAC reconcile, or VIP membership generation
	lastGARPEpoch    atomic.Uint64 // epoch reserved by the most recent sendGARPFor
	lastGARPTime     atomic.Int64  // Unix nanos of the most recent synchronous burst
	lastGARPOwnerGen atomic.Uint64 // owner generation of the last reserved burst
	// Canonical identities of current VIPs lacking a successful synchronous
	// first GARP/NA frame. Guarded by vipMu and pruned to current membership.
	pendingGARPVIPs map[string]struct{}
	// lastMasterReaffirmTime independently rate-limits winner-side refreshes
	// triggered by repeated peer MASTER advertisements.
	lastMasterReaffirmTime atomic.Int64 // Unix nanos of the last winner-side neighbor refresh.
	garpClampWarned        atomic.Bool  // #5695: guards a once-per-instance warn when a configured GARPCount is clamped (never per-send)

	// ownerGen is the identity of the current Master/Backup ownership tenure
	// (#5082). setState bumps it whenever the state actually changes, so every
	// state transition begins a fresh generation. Code that actuates the VIP
	// set via netlink (becomeMaster, ReconcileVIPs) captures the generation
	// before the netlink op and revalidates it afterward: if a demotion raced
	// in and bumped ownerGen, the actuation is stale — roll back the added VIPs
	// and do NOT advertise/emit/GARP for a tenure we have already left. Atomic
	// so log/test readers stay lock-free; the load-bearing check-then-act runs
	// under vipMu below.
	ownerGen atomic.Uint64

	// vipMu serializes VIP netlink actuation (addVIPs/removeVIPs) plus the
	// ownership-generation revalidation across the two goroutines that touch
	// VIPs: the run-loop (becomeMaster/becomeBackup) and the manager's
	// ReconcileVIPs. Holding vipMu across "read gen + actuate + revalidate"
	// makes the check-then-act atomic so a demotion cannot interleave a
	// ReconcileVIPs re-add and strand a BACKUP announcing VIPs (#5082). The
	// lock is uncontended on the normal failover path (ReconcileVIPs is a rare
	// post-programRethMAC reconcile), so it adds no latency to ~60ms failover.
	vipMu sync.Mutex

	// VIP/role divergence accounting for the BACKUP side (#5482). becomeMaster
	// is already fail-closed (#5082): it refuses to publish MASTER when the VIP
	// add fails. The symmetric BACKUP hazard remained: becomeBackup published the
	// BACKUP role via emitEvent even when removeVIPs failed, so a swallowed
	// netlink error left this now-BACKUP node still answering ARP for a VIP it no
	// longer owns (duplicate-address hazard against the new master). We must still
	// publish BACKUP (we ARE stepping down — refusing to emit risks split-brain),
	// so instead of hiding the failure we surface it: vipRemoveFailures is a
	// monotonic count of BACKUP transitions whose synchronous VIP removal failed,
	// and vipDiverged flags that a stale VIP may still be on the wire (cleared once
	// an async reconcile removes it). Atomic so log/test readers stay lock-free.
	vipRemoveFailures atomic.Uint64
	vipDiverged       atomic.Bool

	// vipUpdateFailures/vipUpdateDiverged surface an in-place configuration
	// delta that could not be fully reflected in the kernel. The manager retries
	// desired != stored on its next reconciliation and gates RG readiness while
	// the divergence remains.
	vipUpdateFailures atomic.Uint64
	vipUpdateDiverged atomic.Bool

	// vipReconcileFailed/vipReconcileDiverged track MASTER VIPs whose re-add
	// failed in reconcileVIP (#19896). Guarded by vipMu; keyed by canonical
	// VRRPVIPIdentity so spelling updates stay aligned.
	vipReconcileFailed   map[string]struct{}
	vipReconcileDiverged atomic.Bool

	// vipReconcileBackoff overrides the spacing between stale-VIP remove-reconcile
	// retries (#5482). Zero ⇒ defaultVIPReconcileBackoff. A per-instance field
	// (not a package var) so unit tests shorten it without a shared-global data
	// race against another instance's still-running reconcile goroutine. Set once
	// before the reconcile goroutine starts; the goroutine only reads it.
	vipReconcileBackoff time.Duration

	// netlink seams for VIP actuation. Production leaves them nil and the
	// helpers call netlink live; unit tests inject them to drive addVIPs down
	// a chosen success/failure path without a real kernel interface (#5082).
	linkByNameFn func(name string) (netlink.Link, error)
	addrAddFn    func(link netlink.Link, addr *netlink.Addr) error
	addrDelFn    func(link netlink.Link, addr *netlink.Addr) error

	// onEventDrop is called when an event is dropped due to a full eventCh.
	// Set by the manager to trigger immediate reconciliation.
	onEventDrop func()
	// onStateChange is invoked after emitEvent to propagate leader state transitions
	// to silent VRRP followers (#20935).
	onStateChange func(iface string, groupID int, family string, state VRRPState)

	// addrsFn, when non-nil, overrides interface address enumeration. Unit
	// tests inject it to simulate an address change without a real kernel
	// interface (#2528). Production leaves it nil and interfaceAddrs() queries
	// vi.iface.Addrs() live on every resolve.
	addrsFn func() ([]net.Addr, error)

	// resignAckMu guards resignAcks: the set of #6177 ResignBarriers waiting
	// for THIS instance to finish RELEASING its virtual addresses after a
	// forced resignation. A barrier is armed by the manager BEFORE
	// triggerResign, and reported to from the sites that actually complete a
	// VIP release, so a waiter can never be told "released" by a code path
	// that only signalled the resignation.
	//
	// Arming does NOT shortcut on state: reading "already BACKUP" and
	// completing the barrier immediately would be wrong exactly when it
	// matters, because becomeBackup publishes BACKUP (setState) BEFORE it
	// runs removeVIPs — the VIP can still be on the wire while the state
	// already reads BACKUP. Instead the BACKUP arm of the run loop consumes
	// the resign token and reports there, so a genuinely already-resigned
	// instance completes the barrier on the next loop hop rather than
	// stalling it.
	resignAckMu sync.Mutex
	resignAcks  []*ResignBarrier

	// advertCapacityErr is non-nil when the current configured VIP set cannot
	// produce a legal unfragmented VRRPv3 advertisement for ifaceMTU, so
	// becomeMaster must not claim ownership (#6779, #19453). Initialized by
	// newInstance and recomputed under mu on VIP-set or MTU updates (#10780).
	ifaceMTU          int // cached interface L3 MTU (0 = unknown); guarded by mu
	advertCapacityErr error
}

func newInstance(cfg Instance, iface *net.Interface, eventCh chan<- VRRPEvent, onEventDrop func()) *vrrpInstance {
	cfg.VirtualAddresses = config.DedupeVRRPVIPs(cfg.VirtualAddresses)
	mtu := ifaceMTU(iface)
	capErr := instanceAdvertCapacityErr(cfg, mtu) // #6779, #19453
	return &vrrpInstance{
		cfg:               cfg,
		desiredPreempt:    cfg.Preempt,
		state:             StateInitialize,
		iface:             iface,
		ifaceMTU:          mtu,
		eventCh:           eventCh,
		afPacketFD:        -1,
		ipv6FD:            -1,
		preemptNowCh:      make(chan struct{}, 1),
		resignCh:          make(chan struct{}, 1),
		configUpdatedCh:   make(chan struct{}, 1),
		mtuStateCh:        make(chan struct{}, 1),
		rxCh:              make(chan *VRRPPacket, 64),
		stopCh:            make(chan struct{}),
		stopped:           make(chan struct{}),
		onEventDrop:       onEventDrop,
		advertCapacityErr: capErr,
	}
}

func (vi *vrrpInstance) key() string {
	return StateKey(vi.cfg.Interface, vi.cfg.GroupID, vi.cfg.Family)
}

// configChange15689 is the before/after snapshot updateConfigHeld records
// for the run loop's configUpdatedCh handlers (#15689). Effective
// priorities are computed under the same lock that mutates cfg so the
// MASTER handler can tell "interval or priority changed — advertise now"
// from an unrelated edit, and stepBackup can tell "hold-time changed"
// from an unrelated edit that must preserve an armed countdown.
type configChange15689 struct {
	valid            bool
	oldAdvertiseMS   int
	newAdvertiseMS   int
	oldEffectivePrio int
	newEffectivePrio int
	oldHoldSec       int
	newHoldSec       int
}

// effectivePriorityLocked computes the track-adjusted advertised priority
// from cfg/trackDown via effectivePriority (#17145). Caller MUST hold
// vi.mu (read or write); it never takes the lock itself (mirrors
// advertIntervalLocked, #6230).
func (vi *vrrpInstance) effectivePriorityLocked() int {
	if len(vi.cfg.TrackInterfaces) > 0 {
		eff, _, _ := effectivePriorityMulti(vi.cfg.Priority, vi.cfg.TrackInterfaces, vi.trackDownByIface)
		return eff
	}
	return effectivePriority(vi.cfg.Priority, vi.cfg.TrackPriorityCost, vi.trackDown, vi.cfg.TrackInterface)
}

// takePendingConfigChange consumes the pending #15689 snapshot.
func (vi *vrrpInstance) takePendingConfigChange() configChange15689 {
	vi.mu.Lock()
	defer vi.mu.Unlock()
	c := vi.pendingConfigChange
	vi.pendingConfigChange = configChange15689{}
	return c
}

// Pending-record re-baselining (#15920 reviews, rounds 1-2; #15927).
// Several config updates can coalesce ahead of the capacity-one
// configUpdatedCh token, and a timer/RX/transition event serviced in
// between arms timers from whatever cfg is current at that moment —
// e.g. MASTER's advertTimer.C re-arms at an intermediate
// AdvertiseInterval, or BACKUP's masterDownTimer.C arms a preempt
// hold at an intermediate PreemptHoldTime. If a later update then
// reverts the field to its pre-first-update value, the accumulated
// record would read old==new and the config handler would suppress
// its correction, even though the live timer is armed at the
// intermediate value. Re-baselining old* := armed cfg at every such
// arm keeps old* meaning "the values the live timers were last armed
// under": a genuine no-op sequence stays a no-op (timers untouched),
// while a revert after an intermediate arm reads as a real change
// against the intermediate arm and the handler re-arms/disarms
// accordingly.
//
// The recorded values must be the ones the arm actually used, never a
// later re-read: a manager commit can land between an unlocked cfg
// snapshot (advertiseIntervalMS/masterDownInterval/preemptHoldDuration)
// and a separate note, which would baseline old* to a cfg the timer
// was never armed under. Hence the single invariant for every
// cfg-derived arm in the run loop: snapshot cfg -> Reset timer ->
// note baseline, all under ONE vi.mu hold, from ONE cfg read
// (armAdvertTimer, armMasterDownTimer, armPreemptHold). Paths that
// send a packet without arming (updateVIPs announce) must NOT note.
// Sending the packet itself stays outside the lock (wire I/O); its
// encoding is independently snapshotted under vi.mu in sendAdvert.
//
// Which fields an arm may note is narrower still: only the fields
// the arm's duration actually consumed. An advert-timer arm consumes
// AdvertiseInterval (via armIntervalAppliedLocked); it does NOT put
// the current effective priority on the wire. If it also baselined
// oldEffectivePrio := current, a priority-only commit landing during
// the preceding sendAdvert — whose wire advert still carried the
// pre-commit priority — would net old==new against the record its
// own commit created, and the consumer would suppress the correction
// advert (#15927). Priority is baselined only by
// noteAdvertPriorityLocked from a send that actually carried it:
// sendAdvert snapshots the priority under its lock, and the caller
// notes exactly that sent value after the send returns.

// armIntervalAppliedLocked records that the interval dimension the
// caller just armed a timer from — the locked AdvertiseInterval —
// is now live, by advancing oldAdvertiseMS to it. It deliberately
// does NOT touch oldEffectivePrio: arming a timer does not put a
// priority on the wire (#15927). Caller MUST hold vi.mu; a no-op
// unless a config change is pending.
func (vi *vrrpInstance) armIntervalAppliedLocked() {
	if !vi.pendingConfigChange.valid {
		return
	}
	vi.pendingConfigChange.oldAdvertiseMS = vi.cfg.AdvertiseInterval
}

// noteAdvertPriorityLocked records the effective priority a wire
// advert just carried, advancing oldEffectivePrio to the SENT
// value. That value is whatever sendAdvert snapshotted (via
// getPriority/peer resign paths) at send time; it is passed in,
// never re-read from cfg, so a priority commit landing DURING the
// send keeps its delta (old stays the sent priority, new stays the
// committed one) and the consumer still emits the correction. The
// unconditional write also repairs a stale baseline left by an
// interval-only arm that ran after the commit. A no-op unless a
// config change is pending.
func (vi *vrrpInstance) noteAdvertPriorityLocked(sentPriority int) {
	if !vi.pendingConfigChange.valid {
		return
	}
	vi.pendingConfigChange.oldEffectivePrio = sentPriority
}

// sendSeqNow snapshots sendSeq (the count of emitting sendAdvert
// calls) before a priority-bearing send; the caller passes the value
// to noteAdvertPrioritySeq after the send returns.
func (vi *vrrpInstance) sendSeqNow() uint64 {
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return vi.sendSeq
}

// noteAdvertPrioritySeq is noteAdvertPriority with a send-order guard
// (#15961 Codex #2): if this note's send (identified by seq, captured
// before the send via sendSeqNow) is older than the newest send whose
// note was already applied, the note is DROPPED. Two goroutines emit
// priority-bearing adverts — the run loop (promotion) and the manager
// (VIP announce through sendAdvert's vipMu serialization) — and a
// caller paused between its send and its note must not rewind the
// pending baseline past a newer send's basis, which could fabricate
// or suppress a correction against a superseded basis. Dropping the
// stale note keeps the newer (latest wire) basis — the safe direction.
func (vi *vrrpInstance) noteAdvertPrioritySeq(seq uint64, sentPriority int) {
	vi.mu.Lock()
	if seq < vi.lastNotedSendSeq {
		vi.mu.Unlock()
		return
	}
	if seq > vi.lastNotedSendSeq {
		vi.lastNotedSendSeq = seq
	}
	vi.noteAdvertPriorityLocked(sentPriority)
	vi.mu.Unlock()
}

// masterAdvertAction is what the StateMaster configUpdatedCh consumer
// must do for a consumed change.
type masterAdvertAction int

const (
	masterAdvertNone  masterAdvertAction = iota // nothing: no advert, no re-arm
	masterAdvertRearm                           // re-arm advertTimer only (wire current)
	masterAdvertSend                            // send the correction advert + re-arm
)

// decideMasterConfigAdvert classifies the consumed change, given
// wireAdvertIntervalMS — the MaxAdvertInt cadence the last sendAdvert
// actually emitted, or 0 when no advert has been sent yet.
//
// Priority is unchanged from #15927: any effective-priority delta
// against the SENT baseline (oldEffectivePrio, written only by
// noteAdvertPriority) sends immediately.
//
// Interval leg — all three inputs normalized
// (normalizeAdvertIntervalMS9914) first (#15961): old/new are raw cfg,
// the wire record is the normalized snapshot, and the running timer
// normalizes too, so the comparison names the cadence that actually
// runs. Then, in normalized space:
//
//   - wire == new, old != new: only the timer arm is stale (e.g. a
//     VIP announce rode a shrink onto the wire): Rearm.
//   - wire == new, old == new, wire recorded: nothing owed: None.
//   - wire == new, no advert ever recorded (wire==0): Send rather
//     than trust silence on a cadence nobody has heard.
//   - wire != new: the desired cadence is not what the peer learned
//     — including arm-netted growth (old==new, wire shorter), the
//     #15929 dual-MASTER window if it stayed silent: Send.
//
// Corrections never loop: a Send's own sendAdvert advances the wire
// baseline to new, and its trailing arm keeps old==new==wire for the
// next consumption.
func decideMasterConfigAdvert(change configChange15689, wireAdvertIntervalMS int) masterAdvertAction {
	if !change.valid {
		// No recorded delta (a bare token): preserve the pre-#15929
		// fail-safe — advertise and re-arm rather than risk silence.
		return masterAdvertSend
	}
	if change.oldEffectivePrio != change.newEffectivePrio {
		return masterAdvertSend
	}
	// Compare in NORMALIZED space (#15961 GLM blocker): the record's
	// old/new are RAW cfg values, but the timer that actually runs
	// (advertIntervalFromMS) and the wire record both normalize —
	// capping at 40950ms and flooring to the 10ms quantum
	// (normalizeAdvertIntervalMS9914). Comparing raw to wire made
	// every tolerant out-of-domain cfg (60000ms, or 15ms) look like a
	// growth forever: a redundant correction advert + timer reset on
	// EVERY config token. Normalizing both sides makes
	// armed/desired/wire name the cadence that actually runs.
	oldMS := normalizeAdvertIntervalMS9914(change.oldAdvertiseMS)
	newMS := normalizeAdvertIntervalMS9914(change.newAdvertiseMS)
	wireMS := normalizeAdvertIntervalMS9914(wireAdvertIntervalMS)
	if wireMS == newMS {
		if oldMS != newMS {
			return masterAdvertRearm
		}
		if wireAdvertIntervalMS == 0 {
			// No advert was ever recorded; silence would rely on a
			// timer whose cadence nobody has heard. Send (its own
			// send advances the wire baseline).
			return masterAdvertSend
		}
		return masterAdvertNone
	}
	return masterAdvertSend
}

// armAdvertTimer resets advertTimer at the current cfg interval and
// atomically records that interval as applied (snapshot + Reset +
// interval note under ONE vi.mu hold), so a manager commit cannot
// interleave between the cfg the arm used and the baseline recorded
// for it. It notes ONLY the interval (#15927): no priority is put on
// the wire by this arm, so it must not baseline oldEffectivePrio —
// a priority commit landing during the preceding sendAdvert keeps
// its delta for the consumer's correction. Holding vi.mu across
// Timer.Reset is safe: Reset never calls back into the instance, and
// several existing paths already Stop/Reset timers in the same
// critical-section style (becomeBackup, config handlers); a manager
// commit blocked on the lock simply takes effect — and is recorded —
// after this arm.
func (vi *vrrpInstance) armAdvertTimer(advertTimer *time.Timer) {
	vi.mu.Lock()
	d := advertIntervalFromMS(vi.cfg.AdvertiseInterval)
	advertTimer.Reset(d)
	vi.armIntervalAppliedLocked()
	vi.mu.Unlock()
}

// armMasterDownTimer resets masterDownTimer at masterDownInterval()
// and atomically records the armed interval as applied (same lock
// discipline as armAdvertTimer; priority is not noted — see
// armAdvertTimer, #15927). The duration comes from masterDownLocked
// under the already-held lock — getPriority() takes RLock, so it
// cannot be called here (#6230); masterDownLocked shares
// effectivePriority with getPriority()/prioritySnapshot (#17145), and
// getPriority()'s pending-resignation detour returns that same
// effective priority from the cfg fields read here, so the durations
// agree. With a learned master interval the duration is the peer's
// cadence, not local cfg; baselining then is vacuous for the config
// consumer (it never re-arms a learned-master timer on local
// interval changes) but harmless.
func (vi *vrrpInstance) armMasterDownTimer(masterDownTimer *time.Timer) {
	vi.mu.Lock()
	masterDownTimer.Reset(vi.masterDownLocked())
	vi.armIntervalAppliedLocked()
	vi.mu.Unlock()
}

// armMasterDownSafetyTimer arms the forced-resignation safety net:
// 3x masterDownInterval() with a 500ms floor. That IS a deliberate
// extension beyond the plain master-down arm (a just-resigned node at
// short intervals must not re-elect itself before the peer starts
// advertising), but the 3x input is still cfg-derived, so the arm
// follows the same snapshot -> Reset -> interval note invariant under
// ONE vi.mu hold (Codex3): a manager commit landing during the
// priority-0 sends is the cfg this arm uses and the baseline it
// records, so a later revert reads as a change and the BACKUP config
// consumer re-arms instead of retaining an intermediate horizon.
func (vi *vrrpInstance) armMasterDownSafetyTimer(masterDownTimer *time.Timer) {
	vi.mu.Lock()
	safety := 3 * vi.masterDownLocked()
	if safety < 500*time.Millisecond {
		safety = 500 * time.Millisecond
	}
	masterDownTimer.Reset(safety)
	vi.armIntervalAppliedLocked()
	vi.mu.Unlock()
}

// updateConfigHeld updates priority, preempt, interface-tracking,
// advertise-interval, and gratuitous-ARP-count config in-place without
// restarting, with the #14404 held-RETH exception: a held RETH instance's
// priority 0 is preserved (not clamped to 1), because 0 is the hold
// suppression value from LocalPriorities, not a config error. The atomic
// kernelUpgradeHold flag on the instance is the promotion gate;
// priority 0 is belt-and-suspenders so the instance does not out-advertise
// a live peer while held.
//
// It runs on the manager goroutine, NOT the run-loop goroutine that owns the
// preemptHoldTimer (#2900). It therefore mutates cfg under mu and then signals
// the run loop via configUpdatedCh rather than touching the timer directly —
// the run loop tears down an in-flight hold whose premise the new config has
// invalidated (preempt disabled, priority demoted, or hold-time changed). This
// keeps all preemptHoldTimer Stop/Reset calls on the single run-loop goroutine.
//
// AdvertiseInterval and GARPCount are copied so a day-2 change reaches the
// running instance (#5087, #15689). The run loop consumes configUpdatedCh
// in BOTH states: StateMaster immediately advertises and re-arms
// advertTimer via armAdvertTimer when the interval or effective priority
// changed (a shrink left on the old arm starves BACKUP peers into a
// dual-MASTER window), and StateBackup re-arms masterDownTimer /
// re-validates an armed preempt hold against the recorded change. Before
// #15689 StateMaster never drained the channel, so the token leaked into
// a later BACKUP tenure and the advert timer kept its stale arm until its
// next fire.
func (vi *vrrpInstance) updateConfigHeld(cfg Instance, heldRETH bool) {
	vi.mu.Lock()
	oldAdvertiseMS := vi.cfg.AdvertiseInterval
	oldHoldSec := vi.cfg.PreemptHoldTime
	oldEffective := vi.effectivePriorityLocked()
	if heldRETH && cfg.Priority == 0 {
		vi.cfg.Priority = 0
	} else {
		vi.cfg.Priority = clampConfigPriority(cfg.Priority)
	}
	vi.cfg.Preempt = cfg.Preempt
	vi.cfg.PreemptHoldTime = cfg.PreemptHoldTime
	vi.cfg.AdvertiseInterval = cfg.AdvertiseInterval
	vi.cfg.GARPCount = cfg.GARPCount
	vi.applyParityConfigLocked(cfg)
	vi.desiredPreempt = cfg.Preempt
	// Record the change BEFORE signalling (#15689): the run loop takes
	// this snapshot when it consumes configUpdatedCh to decide whether
	// to advertise/re-arm (MASTER) or disarm vs preserve an armed hold
	// (BACKUP). Effective priority is computed after the mutation so a
	// track-cost change is reflected in newEffectivePrio.
	//
	// Accumulate across coalesced updates (#15920): when a previous
	// update is still unconsumed, keep its per-field baseline (the
	// values the running timers were armed under) and refresh only the
	// desired values, instead of overwriting the whole record with the
	// latest adjacent delta — 60000->100 followed by a GARP-only edit
	// recorded 100->100 and the MASTER handler, seeing no change,
	// never re-armed the still-running 60s advert timer.
	if vi.pendingConfigChange.valid {
		vi.pendingConfigChange.newAdvertiseMS = vi.cfg.AdvertiseInterval
		vi.pendingConfigChange.newEffectivePrio = vi.effectivePriorityLocked()
		vi.pendingConfigChange.newHoldSec = vi.cfg.PreemptHoldTime
	} else {
		vi.pendingConfigChange = configChange15689{
			valid:            true,
			oldAdvertiseMS:   oldAdvertiseMS,
			newAdvertiseMS:   vi.cfg.AdvertiseInterval,
			oldEffectivePrio: oldEffective,
			newEffectivePrio: vi.effectivePriorityLocked(),
			oldHoldSec:       oldHoldSec,
			newHoldSec:       vi.cfg.PreemptHoldTime,
		}
	}
	// #16821 + #17859: this priority assignment supersedes a pending
	// resignation. The configured (in practice cluster-restored)
	// priority was just installed in cfg.Priority above, so the
	// stashed resigning 0 must not survive to be actuated by a
	// later, unrelated becomeBackup. Discard BEFORE releasing mu:
	// commitPendingResign re-checks resignEpoch under mu, so a
	// discard outside this critical section could complete after a
	// commit that already installed the stale 0 (#17859).
	vi.discardPendingResignLocked()
	vi.mu.Unlock()

	// Wake the run-loop select (MASTER and BACKUP both consume
	// configUpdatedCh since #15689) so timers and an armed preempt hold
	// can be re-validated against the new config. Non-blocking: when
	// the signal coalesces into an already-pending token, the pending
	// snapshot above has accumulated the oldest baseline with the
	// newest desired values (#15920), so no timer-relevant change is
	// lost.
	select {
	case vi.configUpdatedCh <- struct{}{}:
	default:
	}
}

// setKernelUpgradeHold records the #14404 kernel-upgrade promotion hold on
// this instance (atomic; read by becomeMaster without vi.mu).
func (vi *vrrpInstance) setKernelUpgradeHold(held bool) {
	vi.kernelUpgradeHold.Store(held)
	if !held {
		vi.kernelHoldRefusalLogged.Store(false)
	}
}

// kernelUpgradeHeld reports the #14404 hold for this instance. Only RETH
// instances (Family == "") are gated; standalone instances are never held
// by the daemon (it only arms the hold on RETH instances via the manager,
// which seeds it on every instance — so gate on RETH identity here too).
func (vi *vrrpInstance) kernelUpgradeHeld() bool {
	if !vi.kernelUpgradeHold.Load() {
		return false
	}
	vi.mu.RLock()
	defer vi.mu.RUnlock()
	return vi.cfg.Family == ""
}

// stepBackup runs one iteration of the StateBackup select. It is called by the
// run loop AND directly by unit tests (the run() preamble unconditionally
// spawns a receiver goroutine that nil-derefs vi.conn on a test instance, so
// tests must not call run() — they drive this seam instead). It returns true
// when the instance has been told to stop (the caller's run loop should
// return).
//
// preemptHoldTimer carries the optional `preempt hold-time` delay (#2850): when
// the masterDownTimer fires while a live lower-priority master is still
// present and a hold-time is configured, the promotion is deferred by arming
// preemptHoldTimer instead of becoming MASTER immediately. handleBackupRx
// cancels the armed hold if a >= -priority master returns.
//
// While the hold is armed, armPreemptHold ALSO keeps masterDownTimer running as
// a liveness watchdog (#4584): a fire while preemptHoldArmed means the held
// master may have gone silent. The masterDownTimer.C case checks
// heldMasterIsStale() — a stale (dead) held master triggers immediate takeover,
// a still-live one re-arms the watchdog and lets the hold run to natural
// expiry — so a held VIP-owning master that dies mid-hold no longer blackholes
// for the full hold-time.
func (vi *vrrpInstance) stepBackup(masterDownTimer, advertTimer, preemptHoldTimer *time.Timer) (stop bool) {
	select {
	case <-vi.stopCh:
		return true
	case pkt := <-vi.rxCh:
		vi.handleBackupRx(pkt, masterDownTimer, preemptHoldTimer)
	case <-masterDownTimer.C:
		// If a preempt hold-time is currently armed, this masterDownTimer fire
		// is the #4584 liveness watchdog, NOT a fresh master-down. armPreemptHold
		// re-armed the timer so a held VIP-owning lower-priority master that DIES
		// mid-hold is detected within one master-down horizon instead of only
		// when the (possibly long) hold-time elapses.
		vi.mu.RLock()
		holdArmed := vi.preemptHoldArmed
		vi.mu.RUnlock()
		if holdArmed {
			if vi.heldMasterIsStale() {
				// The held lower-priority master went SILENT (died) during the
				// hold — nothing is forwarding, so restore the "dead master →
				// immediate takeover" invariant: disarm the hold and become
				// MASTER now instead of blackholing the VIP until the hold
				// expires.
				slog.Info("vrrp: held master silent during preempt hold-time, immediate takeover",
					"key", vi.key())
				vi.disarmPreemptHold(preemptHoldTimer)
				if vi.becomeMaster() {
					vi.armAdvertTimer(advertTimer)
				} else {
					vi.rearmForRetry(masterDownTimer)
				}
			} else {
				// The held master is still alive (adverts keep arriving and
				// refreshing lastMasterSeen). Preserve the preempt-hold intent:
				// re-arm the watchdog and let the hold run to its natural expiry.
				stopAndDrainTimer(masterDownTimer)
				vi.armMasterDownTimer(masterDownTimer)
			}
			return false
		}
		// Master timed out. If this is preemption of a still-live
		// lower-priority master AND a preempt hold-time is configured,
		// defer the takeover by arming the hold timer rather than
		// becoming MASTER now (#2850). Otherwise (no hold-time, the
		// master is genuinely gone, or the one-shot resign bypass is
		// set) become MASTER immediately — today's behavior, unchanged.
		vi.mu.Lock()
		skipHold := vi.skipNextPreemptHold
		vi.skipNextPreemptHold = false
		vi.mu.Unlock()
		if hold := vi.preemptHoldDuration(); !skipHold && hold > 0 && vi.preemptingLiveLowerMaster() {
			slog.Info("vrrp: preempt deferred by hold-time",
				"key", vi.key(), "hold", hold)
			vi.armPreemptHold(masterDownTimer, preemptHoldTimer, hold)
			return false
		}
		if vi.becomeMaster() {
			vi.armAdvertTimer(advertTimer)
		} else {
			vi.rearmForRetry(masterDownTimer)
		}
	case <-preemptHoldTimer.C:
		// The preempt hold-time elapsed (#2850). The hold is no longer
		// armed; clear the flag before deciding (#2900).
		vi.mu.Lock()
		vi.preemptHoldArmed = false
		vi.preemptHoldArmedAt = time.Time{}
		// Gap 3 (#15929): a config token may already be queued whose
		// hold-time change this expiry has not seen (the run loop was
		// blocked until both timers were ready and select picked this
		// case first). Peek WITHOUT consuming: on a hold-time delta,
		// do not promote on the stale expiry — re-arm masterDownTimer
		// at the master-down cadence and return, leaving the token for
		// the configUpdatedCh case. The hold flag was already cleared
		// above, so that case takes its NOT-armed branch: it re-arms
		// masterDownTimer again and, at the next master-down expiry,
		// the takeover decision re-derives from live cfg — arming the
		// NEW hold time if the master is still live and lower.
		// Consuming here would either strand the token in the new
		// MASTER tenure or force this case to duplicate the consumer.
		pendingHoldChanged := vi.pendingConfigChange.valid &&
			vi.pendingConfigChange.oldHoldSec != vi.pendingConfigChange.newHoldSec
		vi.mu.Unlock()
		if pendingHoldChanged {
			slog.Info("vrrp: preempt hold-time elapsed with a pending hold-time change; deferring promotion to config consumption",
				"key", vi.key())
			stopAndDrainTimer(masterDownTimer)
			vi.armMasterDownTimer(masterDownTimer)
			return false
		}
		// RE-VALIDATE before taking over (#2900). A >= -priority master
		// returning during the hold would have re-armed masterDownTimer and
		// stopped this timer (handleBackupRx), but two state changes during
		// the hold window are NOT seen on the wire and so do not cancel it:
		// preempt being disabled, or our effective priority being demoted
		// below the live master by a track-interface link-down. Re-running
		// the same gate the force/sync-hold path uses
		// (shouldPreemptObservedMaster) honours both: preempt must still be
		// enabled AND, when a live master is still present, our effective
		// priority must be strictly higher than its last advert (RFC 5798
		// §6.4.2). A master that went silent during the hold reads as stale
		// (beyond the master-down horizon) and the gate returns true, so a
		// genuine dead-master takeover is still immediate.
		if vi.shouldPreemptObservedMaster() {
			slog.Info("vrrp: preempt hold-time elapsed, taking over",
				"key", vi.key())
			if vi.becomeMaster() {
				vi.armAdvertTimer(advertTimer)
				masterDownTimer.Stop()
			} else {
				vi.rearmForRetry(masterDownTimer)
			}
		} else {
			// Preemption is no longer warranted — do NOT become MASTER.
			// Return to a normal BACKUP tenure by re-arming masterDownTimer
			// so a later silent-master death still triggers takeover. A
			// still-present live master's adverts will keep resetting it
			// (handleBackupRx), so we stay BACKUP as long as it forwards.
			slog.Info("vrrp: preempt hold-time elapsed but preemption no longer valid, staying BACKUP",
				"key", vi.key())
			stopAndDrainTimer(masterDownTimer)
			vi.armMasterDownTimer(masterDownTimer)
		}
	case <-vi.resignCh:
		// #6177 item 1: a forced resignation arrived while this instance is
		// ALREADY BACKUP — a cluster demotion for an RG whose VRRP tenure had
		// already ended (peer preempted us, a link-down demotion landed first,
		// a reconcile-driven re-resign). There is no MASTER tenure to tear
		// down, so nothing more will remove VIPs on our behalf and the token
		// would otherwise sit unread in resignCh forever, stalling the fence
		// barrier until its timeout and downgrading a clean failover to a hold.
		//
		// Consume it here and report the honest verdict: a clean release
		// unless a PREVIOUS removal failed and its #5482 reconcile has not yet
		// cleared the address, in which case a VIP may still be answering ARP
		// and this is not a two-owner-safe resignation.
		// #16821: the VIPs are already off the wire, so actuating the
		// stashed priority 0 here is safe and REQUIRED — ResignRG's contract
		// is that the resigned instance keeps 0 until restored. Leaving the
		// marker pending kept the pre-resign priority in getPriority (so a
		// later MASTER tenure advertised normally) and let a later,
		// unrelated becomeBackup silently install the stale 0.
		vi.applyPendingResign()
		vi.notifyResigned(vi.staleVIPResignErr())
	case <-vi.configUpdatedCh:
		// A config update landed (updateConfigHeld) while this BACKUP select
		// was running (#2900, #15689). Consume the recorded change:
		//
		//   - Hold armed: tear it down ONLY when the change invalidates
		//     its premise — hold-time changed, or preemption is no
		//     longer warranted (shouldPreemptObservedMaster false:
		//     preempt disabled / demoted below the live master). An
		//     unrelated edit (GARPCount, priority raised further) must
		//     preserve the elapsed countdown; destroying it restarted
		//     the full hold on every day-2 edit (#15689). The hold-expiry
		//     re-validation (#2900) still guards the preserved countdown.
		//   - Hold not armed: re-arm masterDownTimer when the local
		//     fallback horizon shrank (no learned master interval — a
		//     cold-start BACKUP otherwise stays stuck at 3× the old
		//     interval, #15689 Scenario B) or when preemption newly
		//     became warranted against a live lower master. With a
		//     learned master interval the peer's cadence owns the timer
		//     (handleBackupRx resets it per advert), so leave it alone.
		change := vi.takePendingConfigChange()
		vi.mu.RLock()
		armed := vi.preemptHoldArmed
		hasLearned := vi.masterAdverInterval > 0
		vi.mu.RUnlock()
		if armed {
			holdChanged := change.valid && change.oldHoldSec != change.newHoldSec
			if holdChanged || !vi.shouldPreemptObservedMaster() {
				slog.Info("vrrp: config update during preempt hold — re-validating",
					"key", vi.key())
				vi.disarmPreemptHold(preemptHoldTimer)
				stopAndDrainTimer(masterDownTimer)
				vi.armMasterDownTimer(masterDownTimer)
			}
			// else: premise intact and hold-time unchanged — preserve
			// the running countdown untouched (#15689).
		} else if vi.backupConfigUpdateNeedsMasterDownReset(change, hasLearned) {
			stopAndDrainTimer(masterDownTimer)
			vi.armMasterDownTimer(masterDownTimer)
		}
	case <-vi.preemptNowCh:
		// Coordinated preemption from ReleaseSyncHold or forced transition
		// from ForceRGMaster. The forcePreemptOnce flag allows a one-shot
		// preemption even when preempt=false, without leaking into the
		// configured preempt value.
		//
		// force=true (ForceRGMaster) is cluster-authoritative and bypasses
		// the peer-priority gate unconditionally. The non-force sync-hold
		// path is gated on shouldPreemptObservedMaster (#2082): a
		// lower-priority preempt-enabled node no longer transiently becomes
		// a second MASTER while a higher-priority peer is legitimately MASTER.
		vi.mu.Lock()
		force := vi.forcePreemptOnce
		vi.forcePreemptOnce = false
		vi.mu.Unlock()
		if force || vi.shouldPreemptObservedMaster() {
			if vi.becomeMaster() {
				vi.armAdvertTimer(advertTimer)
				masterDownTimer.Stop()
				// A coordinated/forced promotion supersedes any pending
				// preempt hold-time countdown (#2850).
				vi.disarmPreemptHold(preemptHoldTimer)
			} else {
				vi.rearmForRetry(masterDownTimer)
			}
			break
		}
		// #7579: the release did NOT promote (preempt=false and no
		// address-owner override), and this is the second deafness window.
		//
		// run() already extends the masterDown timer at STARTUP for exactly
		// this reason — see the comment there: with a 30ms RETH interval the
		// ~97ms timer can fire before the AF_PACKET receiver is capturing peer
		// adverts, and the node then promotes into a healthy peer. That shield
		// is one-shot: handleBackupRx drops the timer back to the short
		// interval on the first advert received, so by the time the sync hold
		// releases — typically seconds later — it is long spent.
		//
		// Sync-hold release is at least as predictable a deaf moment as
		// startup. It fires the instant bulk session sync completes, which is
		// when a just-rebooted node is installing synced sessions and is about
		// to do VIP work; a ~97ms scheduling gap on the receiver goroutine
		// there is unremarkable. The masterDownTimer arm is UNGATED by
		// `preempt` — correctly, since RFC 5798's preempt governs displacing a
		// master you can HEAR, not filling an apparent vacancy — so nothing
		// else stops the promotion, and the observed result was a 12.95s
		// window in which both nodes held RG0 and GARP'd for the same RETH
		// VIPs (#7579).
		//
		// Re-arming costs a delayed takeover ONLY while no advert has been
		// heard since the release, because handleBackupRx resets to the short
		// interval on the first one. So a peer that is actually alive costs
		// nothing, and a peer that genuinely died during the hold is taken over
		// after this interval instead of ~97ms — bounded, and cheap against a
		// dual-owner window.
		if d, rearm := vi.masterDownAfterSyncHoldRelease(); rearm {
			stopAndDrainTimer(masterDownTimer)
			masterDownTimer.Reset(d)
			slog.Info("vrrp: sync hold released without preemption — extending the "+
				"master-down timer while no peer advert has been heard (#7579)",
				"key", vi.key(), "interval", d)
		}
	case <-vi.mtuStateCh:
		vi.reconcileMTUStateTimers(masterDownTimer, advertTimer)
	}
	return false
}

// run is the main state machine loop. Must be called as a goroutine.
func (vi *vrrpInstance) run() {
	defer close(vi.stopped)

	// #8597 (muse-004 K20): Interface and GroupID are immutable for an
	// instance's lifetime (a change rebuilds it), but Priority and Preempt are
	// mu-guarded and written by updateConfigHeld on the manager goroutine.
	startPriority, startPreempt := vi.startupLogFields()
	slog.Info("vrrp: instance starting",
		"key", vi.key(),
		"interface", vi.cfg.Interface,
		"vrid", vi.cfg.GroupID,
		"priority", startPriority,
		"preempt", startPreempt)

	// AF_PACKET captures both families at the link layer. If unavailable, the
	// raw family sockets are the fallback. Dynamic family additions use the
	// same starter and per-family once flags, so run startup racing an address
	// commit cannot launch duplicate receiver goroutines.
	if vi.afPacketFD >= 0 {
		vi.afPacketWG.Add(1)
		go func() {
			defer vi.afPacketWG.Done()
			vi.receiverAfPacket()
		}()
	} else {
		vi.startFallbackReceivers()
	}

	// Transition to Backup state.
	// Remove any stale VIPs that may be on the interface from a previous
	// daemon run or config apply. This ensures BACKUP nodes don't have VIPs.
	// setState precedes surfaceStaleVIP so the async reconcile's state guard sees
	// BACKUP; a swallowed removal failure here would start us as a BACKUP still
	// answering ARP for a stale VIP (#5482).
	staleErr := vi.removeVIPs()
	vi.setState(StateBackup)
	vi.surfaceStaleVIP(staleErr, "run-startup")
	vi.emitEvent()

	// Use an extended initial masterDown timer when preempt is disabled
	// (either from config or sync hold). With short RETH intervals (30ms),
	// the normal masterDown timer (~97ms) can fire before the AF_PACKET
	// receiver starts capturing peer adverts — causing the returning node
	// to erroneously become MASTER. An extended initial timer gives enough
	// time for the receiver to initialize and for the cluster election to
	// determine our role. After the first received advert, handleBackupRx
	// resets the timer to the normal short interval.
	//
	// #7579: the SAME window reopens at sync-hold release; see the
	// preemptNowCh case in stepBackup, which re-arms this interval.
	initialMasterDown := vi.initialMasterDownInterval()
	masterDownTimer := time.NewTimer(initialMasterDown)
	defer masterDownTimer.Stop()

	// Not used until we become Master.
	advertTimer := time.NewTimer(0)
	advertTimer.Stop()
	defer advertTimer.Stop()

	// Preempt hold-time timer (#2850): armed only when the masterDownTimer
	// fires while a live lower-priority master is present and a hold-time is
	// configured. Idle otherwise.
	preemptHoldTimer := time.NewTimer(0)
	preemptHoldTimer.Stop()
	stopAndDrainTimer(preemptHoldTimer)
	defer preemptHoldTimer.Stop()

	for {
		state := vi.getState()

		switch state {
		case StateBackup:
			if vi.stepBackup(masterDownTimer, advertTimer, preemptHoldTimer) {
				return
			}

		case StateMaster:
			if vi.stepMaster(masterDownTimer, advertTimer) {
				return
			}
		}
	}
}

// stepMaster runs one iteration of the StateMaster select. It mirrors
// stepBackup: called by the run loop AND directly by unit tests (run()
// spawns receiver goroutines unsuitable for test instances). Returns
// true when the instance has been told to stop (shutdown resignation
// already performed — the caller must return without further action).
func (vi *vrrpInstance) stepMaster(masterDownTimer, advertTimer *time.Timer) (stop bool) {
	select {
	case <-vi.stopCh:
		vi.resignForShutdown()
		return true
	case pkt := <-vi.rxCh:
		if vi.reconcileDemotedMasterTimers(masterDownTimer, advertTimer) {
			return false
		}
		vi.handleMasterRx(pkt, masterDownTimer, advertTimer)
	case <-advertTimer.C:
		if vi.reconcileDemotedMasterTimers(masterDownTimer, advertTimer) {
			return false
		}
		seq := vi.sendSeqNow()
		sentPriority := vi.getPriority()
		vi.sendAdvert(sentPriority)
		vi.noteAdvertPrioritySeq(seq, sentPriority)
		vi.armAdvertTimer(advertTimer)
	case <-vi.mtuStateCh:
		vi.reconcileDemotedMasterTimers(masterDownTimer, advertTimer)
	case <-vi.configUpdatedCh:
		if vi.reconcileDemotedMasterTimers(masterDownTimer, advertTimer) {
			return false
		}
		if vi.stepDownIfTrackWithdrawn(masterDownTimer, advertTimer) {
			return false
		}
		// Day-2 in-place update while MASTER (#15689). Consuming the
		// token here is what stops it leaking into a future BACKUP
		// tenure. When the advertise interval or the effective
		// priority changed, peers must learn it NOW: send an advert
		// carrying the new MaxAdverInt/priority and re-arm advertTimer
		// at the new interval. Left on the old arm, a shrink (e.g.
		// 60s -> 1s) starves BACKUP peers past their master-down
		// horizon and creates a dual-MASTER window. Unrelated edits
		// (GARPCount/track) leave the running advert timer untouched.
		// #15929 gap 1: an interval GROWTH applied by a cfg-derived
		// arm (advertTimer.C's trailing arm) is live locally but not
		// yet on the wire; decideMasterConfigAdvert still corrects
		// it — only a wire advert carrying the grown cadence (the
		// sendAdvert-tracked wireAdvertIntervalMS) satisfies it.
		change := vi.takePendingConfigChange()
		vi.mu.RLock()
		wireMS := vi.wireAdvertIntervalMS
		vi.mu.RUnlock()
		switch decideMasterConfigAdvert(change, wireMS) {
		case masterAdvertSend:
			seq := vi.sendSeqNow()
			sentPriority := vi.getPriority()
			vi.sendAdvert(sentPriority)
			vi.noteAdvertPrioritySeq(seq, sentPriority)
			stopAndDrainTimer(advertTimer)
			vi.armAdvertTimer(advertTimer)
		case masterAdvertRearm:
			// The desired cadence already reached the wire (e.g. a
			// VIP announce carried the shrink); only the timer arm
			// is still owed.
			stopAndDrainTimer(advertTimer)
			vi.armAdvertTimer(advertTimer)
		case masterAdvertNone:
		}
	case <-vi.resignCh:
		// Forced resignation removes and publishes BACKUP before telling
		// the peer to take over. A failed removal is surfaced by
		// becomeBackup and deliberately does not send priority zero.
		slog.Info("vrrp: forced resignation", "key", vi.key())
		vi.resignWithBurst(masterDownTimer, advertTimer)
		// #16766: invalidate any one-shot preempt kick/force at the
		// resign edge so the first BACKUP iteration cannot consume it
		// as a fresh preempt and re-promote at the stashed priority 0.
		// becomeMaster drains on entry as well. ForceRGMaster now
		// serializes its state check, flag write, and enqueue against
		// state transitions, so a stale BACKUP sample cannot install a
		// force in the new tenure.
		vi.discardPendingPreemptNow()
		// Use an extended safety-net timer instead of stopping entirely.
		// With short RETH intervals (30ms), the normal masterDown timer
		// at priority 0 is only ~120ms, which can re-elect us before the
		// peer starts advertising. The 3x extension is deliberate, but
		// its input is cfg-derived: arm+note atomically (arm-helper
		// invariant) so a commit during the sends above is what the
		// baseline records.
		vi.armMasterDownSafetyTimer(masterDownTimer)
	}
	return false
}

// resignForShutdown makes the final VIP removal before publishing BACKUP or
// sending priority-zero advertisements. Netlink removal can fail transiently
// during interface teardown, so keep vipMu held and retry before surrendering.
// If every attempt fails, retain MASTER publication and do not expedite peer
// takeover; the release barrier receives the failure instead.
func (vi *vrrpInstance) resignForShutdown() {
	vi.vipMu.Lock()
	backoff := vi.vipReconcileBackoff
	if backoff <= 0 {
		backoff = defaultVIPReconcileBackoff
	}
	var err error
	for attempt := 0; attempt <= vipRemoveReconcileMax; attempt++ {
		if attempt > 0 {
			time.Sleep(backoff)
		}
		err = vi.removeVIPsLocked(nil)
		if err == nil {
			vi.setState(StateBackup)
			vi.vipDiverged.Store(false)
			vi.clearReconcileRepairDebtLocked()
			break
		}
	}
	vi.vipMu.Unlock()

	if err != nil {
		vi.vipDiverged.Store(true)
		slog.Error("vrrp: VIP removal failed during resignation shutdown after retries; "+
			"withholding BACKUP publication and priority-zero advertisements",
			"key", vi.key(), "err", err, "attempts", vipRemoveReconcileMax+1)
		vi.notifyResigned(err)
		return
	}
	vi.emitEvent()
	for range 3 {
		vi.sendAdvert(0)
	}
	vi.notifyResigned(nil)
}

// stop signals the instance goroutine to stop, joins in-flight stale-VIP
// removal retries and the raw AF_PACKET receiver before closing socket
// descriptors, and returns any unremoved-VIP error (#20692, #20697, #20899).
func (vi *vrrpInstance) stop() error {
	close(vi.stopCh)

	// #20237: wait for run() to finish (including a MASTER's VIP removal and
	// RFC 5798 priority-0 resignation burst) BEFORE closing descriptors so
	// graceful stop transmits priority-0 adverts on open sockets.
	<-vi.stopped
	// #20697: join any detached BACKUP stale-VIP removal retry before a
	// replacement instance can take ownership of the same VIP.
	vi.reconcileWG.Wait()
	// #20899: wake receiverAfPacket deterministically before joining it so
	// stop() never stalls up to 1s on SO_RCVTIMEO, and close afPacketFD only
	// after the receiver has exited.
	vi.wakeAfPacketReceiver()
	vi.afPacketWG.Wait()
	vi.closeSocketDescriptors()
	stopErr := vi.staleVIPResignErr()
	vi.notifyResigned(stopErr)
	return stopErr
}

// clampConfigPriority bounds a CONFIGURED VRRP priority to the domain the wire
// field can carry, before it is stored on the instance.
//
// Applied at the two CONFIG entry points — the manager's config->instance
// install (manager.go) and updateConfigHeld — and deliberately NOT inside
// newInstance. newInstance is a plain constructor, also used to model states
// the runtime reaches by MUTATION rather than from config: ResignRG sets
// cfg.Priority to 0 under the instance lock, and 0 there is the correct
// representation of a resigning master. Clamping in the constructor made that
// state unconstructible and broke TestGetPriority_TrackMatrix's
// priority-0-resign-passthrough case, which was right to fail.
//
// #8597 / gemini-review-048 finding 17. `instance_send.go` puts
// `uint8(priority)` on the wire while the local state machine compares
// `vi.cfg.Priority` as an int (instance_preempt.go reads it directly, three
// sites). A configured 256 truncated to 0 — and 0 is not merely a low
// priority, it is the RFC 5798 RESIGNATION beacon this package uses to hand
// mastership over (manager.go ResignRG). The node would advertise "take over
// now" forever while believing itself the most preferred candidate.
//
// #8321 recorded this finding's mechanism as real and its REACHABILITY as
// unestablished: "I have not found such a path and I am not asserting there is
// none." muse-004 K17 supplies it, and it is verified by execution rather than
// argued — the `vrrp-group ... priority` leaf carries `ValidateInteger(1, 255)`,
// which the tolerant Store.Load / Store.SyncApply ingress downgrades to a
// warning per #1960, exactly as its chassis-cluster sibling does. Both
// protocols reach a narrow wire field from a wide config int through the same
// door.
//
// The two clamp targets are deliberately different values:
//
//   - Below range -> 1, never 0. Clamping to 0 would install the resignation
//     sentinel from config, which is the bug rather than a bound.
//   - Above range -> 254, never 255. 255 is the IP-ADDRESS-OWNER priority, and
//     it carries semantics beyond "most preferred": preemptEnabled() treats an
//     owner as always-preempting, and track.go exempts it from track-down
//     demotion. Saturating to 255 would silently grant a config those
//     properties. 254 is the highest value that means only "most preferred".
//
// An explicit 255 is passed through untouched: it is in range and it is how an
// operator legitimately declares the address owner.
func clampConfigPriority(p int) int {
	if p == addressOwnerPriority {
		return addressOwnerPriority
	}
	if p < 1 {
		return 1
	}
	if p > 254 {
		return 254
	}
	return p
}
