// Package grpcapi implements the gRPC API server for xpf.
package grpcapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/bootstrapshow"
	"github.com/psaab/xpf/pkg/clockskew"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/clusterfailover"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	ddnspkg "github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/denyaudit"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/feeds"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/fwdstatus"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/hostinbound"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/lldp"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/natpoolalarm"
	"github.com/psaab/xpf/pkg/nfqueue"
	"github.com/psaab/xpf/pkg/pcp"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/psaab/xpf/pkg/sysservices"
	"github.com/psaab/xpf/pkg/upgrade"
	"github.com/psaab/xpf/pkg/vrrp"
)

// maxRecvMsgSize caps an inbound gRPC message (fable-review-164 H-2). grpc-go
// defaults to 4 MiB, which is already enough to crash the pre-fix config
// parser; this explicit 16 MiB cap matches configstore.MaxConfigSize (the
// transport-independent parse ceiling) so an oversized Load/config-sync body
// is rejected at the transport with ResourceExhausted rather than buffered and
// fed to the parser.
const maxRecvMsgSize = 16 << 20 // 16 MiB

// maxSendMsgSize bounds each outbound gRPC message. The extra 1 MiB above
// MaxConfigSize preserves the remote CLI's existing large-configuration
// contract while preventing a unary response from exhausting server memory.
const maxSendMsgSize = maxRecvMsgSize + (1 << 20) // 17 MiB

// FabricPeerMaxRecvMsgSize bounds each inbound gRPC response accepted by the
// fabric peer dialers (Server.dialPeerReached and pkg/cli's
// CLI.dialPeerReachedContext). Tracking maxSendMsgSize (17 MiB, matching #5321's
// cmd/cli maxConfigRecvBytes = configstore.MaxConfigSize + 1 MiB) lets a full
// 10,000-row IPv6 twice-NAT GetSessions page (~4.4 MiB, above grpc-go's 4 MiB
// default) round-trip cleanly without leaving client receives unbounded (#19501).
const FabricPeerMaxRecvMsgSize = maxSendMsgSize

// maxConcurrentStreams caps how many RPCs one HTTP/2 connection may have in
// flight (#6552). grpc-go's SERVER default is unlimited, so before this a
// single connection could open an unbounded number of concurrent streams —
// which is the multiplier that turns a per-request cost into an amplification.
// It is the transport-level companion to the diagnostic semaphore in
// exec_timeout.go: the semaphore bounds how many forks run at once, this
// bounds how many requests can be queued behind it holding handler goroutines
// and stream state.
//
// 256 is far above any real operator load — the local CLI, the remote CLI, the
// Prometheus scrape and the peer's fabric calls together sit in the low tens,
// and long-lived streams (MonitorInterface) are single-digit — so it is a
// runaway ceiling, not a throttle. Applied to BOTH servers: the loopback one
// is not administrator-only (per open #5278), and
// the fabric one is reachable by anything on the fabric segment.
const maxConcurrentStreams = 256

// Config configures the gRPC server.
// DHCPServerStatus is the DHCP read surface this package uses (#9349).
// *dhcpserver.Manager satisfies it; so does the daemon's dhcpApplier.
type DHCPServerStatus interface {
	IsRunning() bool
	GetLeasesWithSource4() ([]dhcpserver.Lease, dhcpserver.LeaseSource)
	GetLeasesWithSource6() ([]dhcpserver.Lease, dhcpserver.LeaseSource)
}

type Config struct {
	Store    *configstore.Store
	DP       grpcRuntime
	EventBuf *logging.EventBuffer
	Routing  *routing.Manager
	FRR      *frr.Manager
	IPsec    *ipsec.Manager
	Cluster  *cluster.Manager
	DHCP     *dhcp.Manager
	// DHCPServer is the read surface `show dhcp server` needs, as an INTERFACE
	// rather than *dhcpserver.Manager (#9349). The daemon's own field became an
	// interface so applyServicesReconcile could be driven by a test; keeping
	// this one concrete would have forced a type assertion at the hand-off and
	// reintroduced the coupling.
	DHCPServer    DHCPServerStatus
	RPMResultsFn  func() []*rpm.ProbeResult   // returns live RPM results
	IPMonStatusFn func() []ipmon.PolicyStatus // returns live ip-monitoring policy status (#1827)
	// NATPoolAlarmsFn returns the active NAT pool-utilization alarms for
	// `show security alarms` (#2079). nil when no monitor is wired.
	NATPoolAlarmsFn func() []natpoolalarm.ActiveAlarm
	// NATPoolExhaustionAlarmsFn returns the active NAT pool-exhaustion
	// alarms for `show security alarms` (#9902 F-026). nil when no monitor
	// is wired.
	NATPoolExhaustionAlarmsFn func() []natpoolalarm.ActiveExhaustionAlarm
	// ClockSkewAlarmsFn returns daemon-resident pre-break fabric-auth clock
	// alarms for `show security alarms` and cluster status (#10025).
	ClockSkewAlarmsFn func() []clockskew.ActiveAlarm
	// PeerSnapshotProtocolAlarmFn returns the active peer snapshot-protocol
	// config-sync deferral alarm for `show system alarms`.
	PeerSnapshotProtocolAlarmFn func() string
	// DeltaSchemaWithheldFn returns the daemon's #7194/#16753 withheld-batch
	// count for `show chassis cluster statistics`. Nil when unwired.
	DeltaSchemaWithheldFn func() uint64
	FeedsFn               func() map[string]feeds.FeedInfo // returns live feed status
	// FeedsAckFn acknowledges only the exact refused dynamic-address feed
	// candidate identified by its ID, candidate and baseline hashes, and old/new
	// prefix counts. Nil when the live feeds manager is unavailable.
	FeedsAckFn func(name string, refusalID uint64, candidateHash, baselineHash string, oldCount, newCount int, actor, reason string) error
	// FeedOverlayFn returns the live dynamic-address feed-prefix overlay
	// (#2049) — an address-name -> union-of-feed-CIDRs map for the active
	// config — consulted by the `match-policies` simulator (#3042) so a
	// feed-backed policy address token resolves to its live feed prefixes.
	// Optional; if nil the simulator uses static address-book content only.
	FeedOverlayFn   func() map[string][]string
	LLDPNeighborsFn func() []*lldp.Neighbor // returns live LLDP neighbors
	// #1387 inc-2: DHCP dynamic-DNS status sources for
	// `show system services dhcp-server dynamic-dns [detail]`. nil when the
	// manager is absent (NoDataplane) — the show renders "not running".
	DDNSStatsFn        func() *dhcpserver.DDNSStats
	DDNSOwnedRecordsFn func() []dhcpserver.DDNSOwnedRecordView
	// #2691 P2: Surface A (router/interface-address) DDNS status sources for
	// `show system services dynamic-dns [detail]`. nil when the manager is
	// absent (NoDataplane).
	SurfaceADDNSStatsFn  func() *ddnspkg.SurfaceAStats
	SurfaceADDNSStatusFn func() []ddnspkg.SurfaceAStatusView
	// #3276: operator force-now / check-now verb for `request system
	// dynamic-dns update`. force=true arms the Surface A force-now latch +
	// nudges an immediate publish; force=false nudges a re-observe pass. Returns
	// (ok, message); honors the per-RG owner gate (no-op + clear message on the
	// backup). nil when the manager is absent (NoDataplane).
	SurfaceADDNSForceFn func(force bool) (bool, string)
	// #2464: per-collector NetFlow v9 / IPFIX write-health for
	// `show services flow-monitoring statistics`. nil when no flow export
	// is wired — the show renders "no flow export configured".
	FlowCollectorHealthFn func() []flowexport.ExporterCollectorHealth
	// #19588: diagnostic flow-export trigger for `request services
	// flow-monitoring test-export`.
	FlowExportTestFn func() ([]flowexport.TestExportResult, error)
	// #19588: rolling 1s (10m) and 1m (24h) interface traffic rate history
	// for `show interfaces rates [1s|1m]`.
	RatesFn func(window time.Duration, iface string) RatesSnapshot
	// #19582: RFC 6887 PCP v2 server callbacks for remote CLI ShowText & SystemAction.
	PCPStatsFn  func() *pcp.Stats
	PCPLeasesFn func() []pcp.LeaseInfo
	PCPClearFn  func(netip.Addr) int
	LBStateFn   func() lb.StateSnapshot // #19580
	LBAgentsFn  func() []lb.AgentInfo   // #19580
	// #846: atomic commit+apply callbacks. The daemon holds its
	// apply semaphore across configstore.Commit, applyConfig, and
	// (for gRPC) syncConfigToPeer, so two concurrent committers
	// can't interleave their commit→apply pairs. Returns ctx.Err()
	// if the request is canceled before the semaphore is acquired
	// (handlers translate to DeadlineExceeded/Canceled).
	CommitFn          func(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error)
	CommitConfirmedFn func(ctx context.Context, authority configstore.CommitAuthority, minutes int) (*config.Config, error)
	// ZeroizeFn runs a factory-reset (zeroize) wipe under the daemon's apply
	// gate (#5281). It acquires the same apply semaphore commit/sync serialize
	// on, enters a TERMINAL reset generation so no concurrent or subsequent
	// config writer can re-create the erased .configdb SSOT or re-render the
	// wiped secrets, runs the passed wipe closure (the factoryreset wipe
	// primitive) while quiesced, and returns nil ONLY when the wipe fully
	// completed. On failure it fail-closes (the box stays recoverable) and
	// returns the error, and the SystemAction handler does NOT stop the daemon.
	// nil in NoDataplane / unit-test builds with no daemon, in which case the
	// handler falls back to an ungated direct wipe (the pre-#5281 behavior).
	ZeroizeFn         func(ctx context.Context, wipe func() error) error
	VRRPMgr           *vrrp.Manager      // native VRRP manager
	RAMgr             *ra.Manager        // embedded RA sender manager
	Version           string             // software version string
	FabricPeerAddrFn  func() []string    // returns peer fabric IPs (fab0, fab1; empty if standalone)
	FabricVRFDeviceFn func() string      // resolves the selected cluster transport VRF at dial time
	FwdSampler        *fwdstatus.Sampler // #881: 5s/1m/5m CPU windows for `show chassis forwarding`
	// ListenersFn returns the EFFECTIVE (post-clamp, post-bind) management
	// listener addresses `show system services` reports (#6385). The daemon
	// wires it to Daemon.effectiveListeners so the remote gRPC renderer and the
	// local CLI read ONE daemon-owned snapshot and can never disagree. nil in a
	// unit-test / no-daemon build, where showSystemServices falls back to the
	// documented loopback defaults.
	ListenersFn func() sysservices.Listeners
	// KernelUpgradeStatusFn returns the #1930 kernel-channel state for
	// `show system kernel-upgrade` (#6495). Wired by the daemon, which reads
	// the durable journal + promotion marker + last-roll record and supplies
	// the cluster hold reason it alone knows. nil in a unit-test / no-daemon
	// build, where the topic reports an idle channel.
	KernelUpgradeStatusFn func() upgrade.ChannelStatus
	// BootstrapImportFn returns the recorded day-0 / bootstrap config-import
	// outcome for `show system bootstrap-import` (#6496). Wired by the daemon
	// to Daemon.BootstrapImportSnapshot — the SAME recorded snapshot /health
	// reports, so the two surfaces cannot disagree about whether a day-0
	// config applied. nil in a unit-test / no-daemon build, where the topic
	// reports that the daemon has not recorded an outcome.
	BootstrapImportFn func() bootstrapshow.Snapshot

	// HostInboundAppliedFn returns the #7181/#17323 APPLIED state of the
	// host-inbound nftables surface. nil in a no-daemon unit-test build; an
	// unset callback renders desired-only rather than claiming "not enforced".
	HostInboundAppliedFn func() hostinbound.Applied
	// PeerLookupFn overrides how the primary listener's #5278 authorization
	// gate learns which local account owns a connection. Production leaves it
	// nil and the gate calls authz.LookupPeer, which reads the kernel's socket
	// table. A test wires it so a case can state WHICH principal is calling
	// instead of testing whichever account runs the suite; the kernel lookup
	// itself is covered against live sockets in pkg/authz, and
	// TestProductionServerEnforcesRealPeerIdentity_5278 closes the loop here
	// with no injection at all.
	PeerLookupFn func(client, server net.Addr) authz.PeerIdentity
	// D11ArmFn is the daemon-owned one-shot attestation authority arm.
	D11ArmFn func(runID string, permitEpoch uint64, markerHex string) error
	// D11LedgerFn returns the daemon-owned bounded D11 evidence snapshot.
	D11LedgerFn func() *nfqueue.D11LedgerSnapshot
}

// Server implements the BpfrxService gRPC service.
type Server struct {
	pb.UnimplementedBpfrxServiceServer
	// unenforceableDenyWarned dedups the #7172 cut-5b advisory that a class's
	// deny-commands pattern can never fire on this surface. It is a property of
	// the CONFIG, not of a request, and the check runs on the authorization
	// path — so without a dedup it would log at REQUEST rate, which this
	// project's logging rules forbid outright for anything per-request.
	//
	// Keyed by class AND both pattern sources, so a commit that CHANGES a
	// pattern warns again rather than being suppressed by the earlier one. A
	// key is stored on the first CHECK, not only on a warning, so the #9340
	// per-alternative analysis runs once per class and pattern, never per
	// request.
	unenforceableDenyWarned sync.Map
	store                   *configstore.Store
	dp                      grpcRuntime
	eventBuf                *logging.EventBuffer
	routing                 *routing.Manager
	frr                     *frr.Manager
	ipsec                   *ipsec.Manager
	cluster                 *cluster.Manager
	// monitorClusterStateFn exposes the live ownership view to the interface
	// monitor; nil uses cluster directly. Tests can advance RG ownership while
	// a stream is open without a real cluster manager.
	monitorClusterStateFn       func() monitorClusterState
	dhcp                        *dhcp.Manager
	dhcpServer                  DHCPServerStatus
	rpmResultsFn                func() []*rpm.ProbeResult
	ipmonStatusFn               func() []ipmon.PolicyStatus
	natPoolAlarmsFn             func() []natpoolalarm.ActiveAlarm
	natPoolExhaustionAlarmsFn   func() []natpoolalarm.ActiveExhaustionAlarm
	clockSkewAlarmsFn           func() []clockskew.ActiveAlarm
	peerSnapshotProtocolAlarmFn func() string
	deltaSchemaWithheldFn       func() uint64
	feedsFn                     func() map[string]feeds.FeedInfo
	feedsAckFn                  func(name string, refusalID uint64, candidateHash, baselineHash string, oldCount, newCount int, actor, reason string) error
	feedOverlayFn               func() map[string][]string
	lldpNeighborsFn             func() []*lldp.Neighbor
	ddnsStatsFn                 func() *dhcpserver.DDNSStats
	ddnsOwnedRecordsFn          func() []dhcpserver.DDNSOwnedRecordView
	pcpStatsFn                  func() *pcp.Stats
	pcpLeasesFn                 func() []pcp.LeaseInfo
	pcpClearFn                  func(netip.Addr) int
	surfaceADDNSStatsFn         func() *ddnspkg.SurfaceAStats
	surfaceADDNSStatusFn        func() []ddnspkg.SurfaceAStatusView
	surfaceADDNSForceFn         func(force bool) (bool, string)
	flowCollectorHealthFn       func() []flowexport.ExporterCollectorHealth
	flowExportTestFn            func() ([]flowexport.TestExportResult, error)
	ratesFn                     func(window time.Duration, iface string) RatesSnapshot
	lbStateFn                   func() lb.StateSnapshot
	lbAgentsFn                  func() []lb.AgentInfo
	commitFn                    func(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error)
	commitConfirmedFn           func(ctx context.Context, authority configstore.CommitAuthority, minutes int) (*config.Config, error)
	zeroizeFn                   func(ctx context.Context, wipe func() error) error
	vrrpMgr                     *vrrp.Manager
	raMgr                       *ra.Manager
	fwdSampler                  *fwdstatus.Sampler
	startTime                   time.Time
	addr                        string
	version                     string
	// listenersFn returns the effective management-listener snapshot for
	// `show system services` (#6385). Wired from Config.ListenersFn; nil in a
	// no-daemon unit-test build.
	listenersFn func() sysservices.Listeners
	// sshdStateFn overrides the shared sshd probe in renderer tests.
	sshdStateFn func() sysservices.SSHDState
	// kernelUpgradeStatusFn backs the `kernel-upgrade` ShowText topic (#6495).
	// Wired from Config.KernelUpgradeStatusFn; nil in a no-daemon unit build.
	kernelUpgradeStatusFn func() upgrade.ChannelStatus
	// bootstrapImportFn returns the recorded day-0 import outcome for the
	// `bootstrap-import` ShowText topic (#6496). Wired from
	// Config.BootstrapImportFn; nil in a no-daemon unit-test build.
	bootstrapImportFn    func() bootstrapshow.Snapshot
	hostInboundAppliedFn func() hostinbound.Applied
	// requestedAddr is the primary gRPC bind requested at construction
	// (--grpc-addr). Immutable, so it is read without effMu; it is the fallback
	// address reported while pre-bind and on a bind failure (#6385/#6401).
	requestedAddr string
	// ifindexByName resolves a netdev name to its kernel ifindex when
	// building the session {ifindex, VLAN} -> interface-name table. nil
	// means the real kernel lookup; tests inject a fixed table so the
	// session-identity paths are exercisable without real netdevs.
	ifindexByName func(string) (int, error)
	// effMu guards the primary gRPC listener state Run records for the
	// `show system services` effective-listener snapshot (#6385/#6401): effAddr
	// is the actual bound address (post-#5035 clamp, post-net.Listen), effState
	// tracks pre-bind → serving → failed. The daemon reads them via
	// EffectiveListener so the CLI reports what the listener is truly doing, not
	// the requested --grpc-addr.
	effMu    sync.Mutex
	effAddr  string
	effState grpcListenState
	// primaryEscalations counts primary-listener faults reported at ERROR
	// rather than Warn (#7611). It is the queryable form of the escalation
	// policy on supervisePrimaryListener, so the levels can be bound as a
	// property rather than by matching log text.
	primaryEscalations atomic.Uint64
	fabricPeerAddrFn   func() []string
	fabricVRFDeviceFn  func() string
	peerSystemActionFn func(ctx context.Context, req *pb.SystemActionRequest) (*pb.SystemActionResponse, error)
	// peerZonePairSummaryFn is a test seam for the GetZonePairSummary peer
	// fan-out leg (#3592). Production leaves it nil and proxyPeerZonePairSummary
	// dials the real peer; a unit test wires it to observe the forwarded
	// request (x-peer-forwarded metadata) without a live peer.
	peerZonePairSummaryFn func(ctx context.Context, req *pb.GetZonePairSummaryRequest) (*pb.GetZonePairSummaryResponse, error)
	// peerSessionSummaryFn is the GetSessionSummary analog of
	// peerZonePairSummaryFn (#5320). Production leaves it nil and
	// proxyPeerSessionSummary dials the real peer; a unit test wires it to
	// drive the peer_status classification (OK / UNREACHABLE / NOT_APPLICABLE)
	// without a live peer.
	peerSessionSummaryFn func(ctx context.Context) (*pb.GetSessionSummaryResponse, error)
	// peerLookupFn resolves a connection's peer identity for the #5278
	// authorization gate on the PRIMARY listener. Production leaves it nil and
	// lookupPeer falls back to authz.LookupPeer; wired from Config.PeerLookupFn.
	d11ArmFn     func(runID string, permitEpoch uint64, markerHex string) error
	d11LedgerFn  func() *nfqueue.D11LedgerSnapshot
	peerLookupFn func(client, server net.Addr) authz.PeerIdentity
	// fabricAuthKeyFn is a test seam for the #4107 fabric-listener PSK auth.
	// Production leaves it nil and fabricAuthKey() reads the live control-link
	// key from the cluster manager; a unit test wires it to inject a key
	// without building a full cluster.Manager.
	fabricAuthKeyFn func() []byte
	// heartbeatAuthSeenFn is a test seam for the #4107 fabric downgrade-guard
	// arming signal. Production leaves it nil and heartbeatPeerAuthSeen() reads
	// cluster.Manager.HeartbeatPeerAuthSeen(); a unit test wires it to drive the
	// heartbeat-armed state without a live heartbeat receiver.
	heartbeatAuthSeenFn func() bool
	// fabricAuthNowFn is a test seam for fabric token verification, replay
	// window handling, and bounded rollout grace. Production uses time.Now.
	fabricAuthNowFn func() time.Time
	// fabricAuthGraceMu guards the configured-key unarmed rollout timer.
	fabricAuthGraceMu         sync.Mutex
	fabricAuthUnarmedSince    time.Time
	fabricAuthUnarmedSinceSet bool
	// fabricPeerAuthSeen is the sticky #4107 downgrade guard: set true once a
	// valid PSK token has authenticated on the fabric listener. After that, a
	// tokenless fabric RPC is rejected (a downgrade to cleartext once both
	// nodes are keyed is an attack), not treated as a key-rollout grace case.
	fabricPeerAuthSeen atomic.Bool
	// fabricMutationReplay makes HMAC tokens for fabric mutations single-use
	// on this receiving Server instance (#16020).
	fabricMutationReplay fabricMutationReplayCache
	// fabricSkew holds the #6708 measured peer wall-clock skew: a token that
	// verifies under an accepted key but at a window outside the accept band
	// is an AUTHENTICATED statement of how far the peer's clock is out.
	fabricSkew fabricSkewState
	// fabricListenerMu guards fabricListenerUp (#5047). The fabric-listener
	// supervisor records per-address up/down health so a status surface (or the
	// caller) can observe whether the network-exposed peer-proxy gRPC surface is
	// currently serving. Keyed by bind address because a dual-fabric deployment
	// runs two supervisors (fab0 + fab1) against one Server.
	fabricListenerMu sync.Mutex
	fabricListenerUp map[string]bool
	// fabricConnGate bounds concurrent fabric-listener connections at
	// Accept time (#16478, fabric_conn_bound_16478.go). An atomic pointer
	// because bare &Server{} test fixtures never install one (nil =
	// unwrapped) while NewServer always does; reads happen on the accept
	// path, which must not take fabricListenerMu.
	fabricConnGate atomic.Pointer[fabricConnGate]
	// primaryGateStore holds *primaryConnGate (#19374), reusing Server's
	// existing sync.Map field type so Server's distinct-type count stays flat.
	primaryGateStore sync.Map
	// monitorStatus coalesces the userspace-dataplane Status() control-socket
	// query for the MonitorInterface streaming path (#5707). Every open stream
	// polls once per second and summary mode reads every configured interface
	// each tick, so without coalescing N interfaces across S concurrent streams
	// issue O(N*S) Status() calls per tick, contending on the shared helper
	// control socket and starving session installs. The cache serves one fetched
	// snapshot to every caller within monitorStatusTTL, collapsing the fan-out to
	// O(1) queries per tick regardless of interface or subscriber count. Lazily
	// built by monitorStatusReader; a test may pre-seed it with an injected clock.
	monitorStatusOnce sync.Once
	// streamWatchersActive and streamFirstMsgRecvActive track live #9051
	// re-auth watcher goroutines and #18768 bounded first-message RecvMsg
	// helper goroutines so tests can assert deterministic zero-leak exit.
	streamWatchersActive     atomic.Int64
	streamFirstMsgRecvActive atomic.Int64
	monitorStatusCache       *monitorStatusCache
}

func (s *Server) userspaceDataplaneStatus() (dpuserspace.ProcessStatus, error) {
	provider, ok := s.dpProbe().(userspaceStatusProvider)
	if !ok {
		return dpuserspace.ProcessStatus{}, fmt.Errorf("userspace status unavailable")
	}
	return provider.Status()
}

func (s *Server) userspaceDataplaneFIB() (uint32, []dpuserspace.FibRouteWire, error) {
	provider, ok := s.dpProbe().(userspaceFIBProvider)
	if !ok {
		return 0, nil, fmt.Errorf("userspace helper FIB unavailable")
	}
	return provider.DumpFIB()
}

func (s *Server) userspaceDataplaneControl() (userspaceControlProvider, error) {
	provider, ok := s.dpProbe().(userspaceControlProvider)
	if !ok {
		return nil, fmt.Errorf("userspace dataplane control unavailable")
	}
	return provider, nil
}

// NewServer creates a new gRPC server.
//
// The primary listener is loopback-only AND per-principal authorized (#5278).
// Loopback is a location, not an identity: the daemon provisions every `system
// login user` a real shell account, so a `read-only` class holder can dial
// 127.0.0.1:50051 directly, and pkg/cli's RBAC check runs in the CLI process
// where such a caller simply does not run it. Run therefore does BOTH — it
// clamps a non-loopback bind back to loopback (clampGRPCBindToLoopback, #5035)
// AND installs the login-class authorization chain (authz.go) that derives the
// caller's account from the kernel's socket table and denies any RPC the
// caller's class does not hold. Cross-node access still uses the separately
// authenticated fabric listener (RunFabricListener), not this one.
func NewServer(addr string, cfg Config) *Server {
	s := &Server{
		store:                       cfg.Store,
		dp:                          cfg.DP,
		eventBuf:                    cfg.EventBuf,
		routing:                     cfg.Routing,
		frr:                         cfg.FRR,
		ipsec:                       cfg.IPsec,
		cluster:                     cfg.Cluster,
		dhcp:                        cfg.DHCP,
		dhcpServer:                  cfg.DHCPServer,
		rpmResultsFn:                cfg.RPMResultsFn,
		ipmonStatusFn:               cfg.IPMonStatusFn,
		natPoolAlarmsFn:             cfg.NATPoolAlarmsFn,
		natPoolExhaustionAlarmsFn:   cfg.NATPoolExhaustionAlarmsFn,
		clockSkewAlarmsFn:           cfg.ClockSkewAlarmsFn,
		peerSnapshotProtocolAlarmFn: cfg.PeerSnapshotProtocolAlarmFn,
		deltaSchemaWithheldFn:       cfg.DeltaSchemaWithheldFn,
		feedsFn:                     cfg.FeedsFn,
		feedsAckFn:                  cfg.FeedsAckFn,
		feedOverlayFn:               cfg.FeedOverlayFn,
		lldpNeighborsFn:             cfg.LLDPNeighborsFn,
		ddnsStatsFn:                 cfg.DDNSStatsFn,
		ddnsOwnedRecordsFn:          cfg.DDNSOwnedRecordsFn,
		pcpStatsFn:                  cfg.PCPStatsFn,
		pcpLeasesFn:                 cfg.PCPLeasesFn,
		pcpClearFn:                  cfg.PCPClearFn,
		surfaceADDNSStatsFn:         cfg.SurfaceADDNSStatsFn,
		surfaceADDNSStatusFn:        cfg.SurfaceADDNSStatusFn,
		surfaceADDNSForceFn:         cfg.SurfaceADDNSForceFn,
		flowCollectorHealthFn:       cfg.FlowCollectorHealthFn,
		flowExportTestFn:            cfg.FlowExportTestFn,
		ratesFn:                     cfg.RatesFn,
		lbStateFn:                   cfg.LBStateFn,
		lbAgentsFn:                  cfg.LBAgentsFn,
		commitFn:                    cfg.CommitFn,
		commitConfirmedFn:           cfg.CommitConfirmedFn,
		zeroizeFn:                   cfg.ZeroizeFn,
		vrrpMgr:                     cfg.VRRPMgr,
		raMgr:                       cfg.RAMgr,
		fwdSampler:                  cfg.FwdSampler,
		startTime:                   time.Now(),
		addr:                        addr,
		requestedAddr:               addr,
		version:                     cfg.Version,
		fabricPeerAddrFn:            cfg.FabricPeerAddrFn,
		fabricVRFDeviceFn:           cfg.FabricVRFDeviceFn,
		listenersFn:                 cfg.ListenersFn,
		kernelUpgradeStatusFn:       cfg.KernelUpgradeStatusFn,
		bootstrapImportFn:           cfg.BootstrapImportFn,
		hostInboundAppliedFn:        cfg.HostInboundAppliedFn,
		peerLookupFn:                cfg.PeerLookupFn,
		d11ArmFn:                    cfg.D11ArmFn,
		d11LedgerFn:                 cfg.D11LedgerFn,
	}
	// #16478: bound pre-auth fabric connections. Installed here (not
	// lazily) so every NewServer-built server wraps its fabric listeners;
	// bare &Server{} fixtures keep a nil gate and unwrapped listeners.
	// The peer classifier reads fabricPeerAddrFn live per Accept, so a
	// comms rebind is honoured without rebuilding the gate.
	s.fabricConnGate.Store(newFabricConnGate(fabricMaxConnsTotal, fabricPeerReserve, s.isFabricPeerRemote))
	s.setPrimaryConnGate(newPrimaryConnGate(primaryMaxConnsTotal, primaryRootReserve, primaryMaxConnsPerUID, primaryMaxConnsUnattributed, primaryHandshakeHeadroom))
	return s
}

// grpcListenState tracks the primary gRPC listener lifecycle for the
// `show system services` effective-listener snapshot (#6385/#6401).
type grpcListenState int

const (
	// grpcPreBind: constructed, Run has not yet bound the listener (the brief
	// startup window). gRPC is loopback and essentially always binds, so this
	// renders as Listening on the requested address rather than flagging a
	// transient failure.
	grpcPreBind grpcListenState = iota
	// grpcListening: net.Listen succeeded and the serve loop is active.
	grpcListening
	// grpcFailed: net.Listen failed or the serve loop exited (Run returned) —
	// the control plane is no longer serving on this listener.
	grpcFailed
)

// EffectiveListener returns the effective state of the primary gRPC listener
// for the shared `show system services` snapshot (#6385/#6401): Listening with
// the actual bound address while serving, Failed on a bind failure / serve exit
// (with the requested/last-known address), or — in the brief pre-bind startup
// window — Listening on the requested address. gRPC is always configured, so it
// is never reported Disabled.
func (s *Server) EffectiveListener() sysservices.Listener {
	s.effMu.Lock()
	defer s.effMu.Unlock()
	switch s.effState {
	case grpcListening:
		return sysservices.Listener{Addr: s.effAddr, State: sysservices.StateListening}
	case grpcFailed:
		addr := s.effAddr
		if addr == "" {
			addr = s.requestedAddr
		}
		return sysservices.Listener{Addr: addr, State: sysservices.StateFailed}
	default: // grpcPreBind
		return sysservices.Listener{Addr: s.requestedAddr, State: sysservices.StateListening}
	}
}

func (s *Server) setListenState(addr string, state grpcListenState) {
	s.effMu.Lock()
	s.effAddr = addr
	s.effState = state
	s.effMu.Unlock()
}

// Run starts the gRPC server and blocks until ctx is cancelled.
// grpcStopTimeout bounds the graceful shutdown of a gRPC listener (#4910). On
// ctx cancellation a listener first tries GracefulStop so in-flight RPCs can
// finish, but the unbounded server-streaming MonitorInterface RPC only watches
// its client stream context — a client holding that stream open would
// otherwise block GracefulStop, and therefore Run / RunFabricListener, forever
// (a stuck daemon stop / failover / restart). After this grace period the
// server is force-Stop()'d so shutdown always completes.
const grpcStopTimeout = 2 * time.Second

// stopGRPCServer stops srv with a BOUNDED graceful shutdown (#4910):
// GracefulStop runs in a goroutine so active RPCs get a chance to finish, but
// if they have not within timeout, Stop() force-closes the connections —
// which cancels a stuck streaming handler's stream context so it returns and
// GracefulStop unblocks. A normal, RPC-idle shutdown (or one where every
// client has disconnected) returns as soon as GracefulStop completes, well
// before the timeout, so a clean disconnect drops nothing.
func stopGRPCServer(srv *grpc.Server, timeout time.Duration) {
	stopped := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(timeout):
		srv.Stop()
		<-stopped
	}
}

// grpcHostIsLoopback reports whether a gRPC bind host is a loopback address.
// It mirrors the web-management / cluster bind doctrine (#4903/#4928): an EMPTY
// host is the Go wildcard spelling (`net.SplitHostPort(":50051")` yields host ""
// and listens on ALL interfaces) and is NOT loopback; the literal "localhost"
// is a legitimate loopback bind spelling; an unparseable, non-loopback host
// fails safe as NON-loopback so the bind is clamped rather than left exposed.
func grpcHostIsLoopback(host string) bool {
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// clampGRPCBindToLoopback pulls a non-loopback PRIMARY gRPC bind back to a
// loopback of the same address family (#5035). The primary listener carries no
// TLS and no network-facing authentication: since #5278 it authorizes each
// caller by the LOCAL account that owns the peer socket, which is an answer the
// kernel can only give for a caller on this host. A non-loopback `--grpc-addr`
// (`0.0.0.0`, a routable address) would therefore expose the destructive
// surface (SystemAction zeroize/reboot/halt/power-off, Commit/Delete/Rollback,
// the whole config surface) to callers the gate can attribute to nobody.
//
// #5278 changes what that costs rather than making the clamp optional. Such a
// caller now has no socket row on this host, so authz.LookupPeer reports it
// unattributed and every RPC is DENIED — the exposure would be a reachable
// listener answering PermissionDenied, not an open control plane. The clamp
// stays because a listener that can only refuse is still a listener worth not
// publishing, and because the availability direction is the one that bites: a
// legitimate remote administrator cannot be served here at all. Unlike the
// web-management clamp there is NO auth mode that unlocks a non-loopback bind:
// the intentionally network-exposed gRPC surface is the SEPARATE fabric
// listener (RunFabricListener), which authenticates (#4107) and allowlists
// (#4122) every call. A genuine loopback bind (127.0.0.0/8, ::1, "localhost")
// is returned unchanged; a bind whose host part fails to split (no port to
// clamp) is also returned unchanged.
func clampGRPCBindToLoopback(addr string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || grpcHostIsLoopback(host) {
		return addr, false
	}
	loopback := "127.0.0.1"
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		// An IPv6 (non-v4-mapped) bind clamps to the IPv6 loopback so the
		// listener stays same-family.
		loopback = "::1"
	}
	return net.JoinHostPort(loopback, port), true
}

func (s *Server) Run(ctx context.Context) error {
	// Fail-safe loopback clamp (#5035): the primary gRPC listener authorizes by
	// LOCAL peer credentials (#5278), which the kernel can only supply for a
	// caller on this host, so a non-loopback bind would publish the destructive
	// RPC surface to callers it can only refuse. Pull it back to a loopback of
	// the same family and WARN; the daemon still boots and gRPC stays reachable
	// on loopback (the console/SSH remain the lifeline). Cross-node access uses
	// the authenticated fabric listener, not this one.
	if clamped, ok := clampGRPCBindToLoopback(s.addr); ok {
		slog.Warn("gRPC bind is non-loopback but the primary gRPC listener authorizes by local peer credentials (loopback-only trust boundary); clamping to loopback — use the authenticated cluster fabric listener for cross-node access — #5035/#5278",
			"requested", s.addr, "clamped", clamped)
		s.addr = clamped
	}
	// #7611: supervise, rather than bind-once. Before this a bind or serve
	// fault was TERMINAL — `Run` is called exactly once from
	// `startGRPCServer`, so the loopback endpoint was gone for the life of the
	// process and every gRPC-driven surface (the remote `cli`, `show`, `clear`,
	// commit) with it. The fabric listener has had this since #5047; this is
	// the second of the two listeners that comment applies to.
	//
	// Returns nil on a clean ctx-cancel shutdown. The pre-#7611 contract
	// returned the serve error, which the daemon logged non-fatally; with a
	// supervisor there is no terminal error to return.
	return s.supervisePrimaryListener(ctx, primarySupervisorConfig{
		backoffBase:    primaryBackoffBase,
		backoffMax:     primaryBackoffMax,
		healthyServe:   primaryHealthyServe,
		addrInUseGrace: primaryAddrInUseGrace,
		listen: func(context.Context) (net.Listener, error) {
			return net.Listen("tcp", s.addr)
		},
		serve: func(ctx context.Context, lis net.Listener) error {
			return s.serveUntilDone(ctx, s.buildPrimaryServer(), s.primaryBoundListener(lis))
		},
	})
}

// Backoff shape for the primary listener supervisor. Deliberately the same
// order of magnitude as the fabric listener's: the loopback bind is cheap and a
// transient fault should recover in well under a second, while a permanent one
// must not spin.
const (
	primaryBackoffBase  = 100 * time.Millisecond
	primaryBackoffMax   = 30 * time.Second
	primaryHealthyServe = 30 * time.Second
	// primaryAddrInUseGrace bounds how long the primary listener will keep
	// retrying an EADDRINUSE before giving up and failing the daemon (#8233).
	//
	// SIZED AGAINST TimeoutStopSec IN THE UNIT, NOT PICKED. test/incus/
	// xpfd.service sets Restart=on-failure / RestartSec=1 / TimeoutStopSec=20,
	// so a restart starts the new process ONE second after the old one is asked
	// to stop while the old one has TWENTY to exit. EADDRINUSE at startup is
	// therefore routinely transient — it is the predecessor legitimately
	// shutting down — and anything shorter than TimeoutStopSec turns a slow
	// shutdown into a restart LOOP, because Restart=on-failure makes a fatal
	// exit the very thing that re-triggers the start.
	//
	// TestPrimaryAddrInUseGraceExceedsUnitStopTimeout_8233 parses the unit and
	// fails if this stops clearing it, so raising TimeoutStopSec cannot
	// silently reintroduce that loop.
	primaryAddrInUseGrace = 30 * time.Second
)

// ErrManagementPortHeld reports that the primary gRPC listener could not bind
// because something else already holds the management port, and kept failing
// for longer than primaryAddrInUseGrace (#8233).
//
// The daemon treats this as FATAL. Before #8233 the supervisor retried every
// bind failure forever and Run returned nil, so a second xpfd came up with a
// permanently dead management listener and no external signal (#8195) — every
// gRPC-driven surface gone, the rest of the daemon running and writing to the
// same host and the same epoch files.
//
// It does NOT close the mixed-version window: a supervisor that ignores the
// exit code can still start a second daemon, and nothing here helps a node
// already in the two-daemon state. #7501's live-sibling refiner remains the
// mechanism that TOLERATES that state; this reduces how often it is reached.
//
// #14581 narrows WHEN this is returned: only when the holder is attributed
// to a privileged uid (0 or our own — what another xpfd runs as). A
// non-root or unattributed holder keeps the supervisor retrying and
// alarming instead of exiting, because fatal-on-any-holder handed any
// unprivileged port squatter a persistent control-plane kill switch.
var ErrManagementPortHeld = errors.New("management port already bound by another process")

type primarySupervisorConfig struct {
	backoffBase  time.Duration
	backoffMax   time.Duration
	healthyServe time.Duration
	// addrInUseGrace bounds retries of an EADDRINUSE bind before the supervisor
	// gives up and returns ErrManagementPortHeld. A test sets it small; nothing
	// else varies it.
	addrInUseGrace time.Duration
	// holderCheck attributes the process holding the management port at
	// the #8233 fatal decision (#14581). nil means the production
	// kernel lookup (authz.LookupListenerOwnerForSupervisor). A test
	// sets it to drive the privileged / non-privileged / unattributed
	// branches without depending on who holds a port on the test box.
	holderCheck func(addr string) (authz.ListenerOwner, error)
	// selfUID is this process's uid for holderCheck's Privileged call.
	// Zero in production means os.Getuid() at the decision point; a
	// test sets it so the "own uid" arm is reachable without root.
	selfUID int
	// listen binds a fresh loopback listener. The #5035/#5278 clamp is NOT
	// here: it mutates s.addr and must run once, before the loop, or a
	// re-bind would re-clamp an already-clamped address and re-warn on every
	// retry.
	listen func(ctx context.Context) (net.Listener, error)
	// serve serves the primary gRPC service until it faults or ctx is
	// cancelled. nil means a clean shutdown, not a fault.
	serve func(ctx context.Context, lis net.Listener) error
}

// primaryListenerEscalations counts faults reported at ERROR rather than Warn.
//
// This is the queryable form of the escalation policy below, so a test can bind
// it as a property instead of grepping log output — a log-string assertion
// would be a probe keyed to the message text rather than to the behaviour, and
// would survive a change that silently downgraded the level.
func (s *Server) primaryListenerEscalations() uint64 {
	return s.primaryEscalations.Load()
}

// supervisePrimaryListener retries the loopback bind/serve with bounded
// exponential backoff while ctx is live.
//
// WHY THE LOG LEVELS DIFFER FROM THE FABRIC SUPERVISOR, which is otherwise the
// model for this function. The fabric listener's state is exported through
// `setFabricListenerUp` into cluster health, so a fault is observable off-box
// and its log can sit at Warn with per-tick Debug. The primary listener's state
// reaches `sysservices.Listeners` and no further: the local console CLI reads it
// in-process, and `show system services` reads it OVER THE GRPC THAT IS DOWN. It
// is on neither REST nor Prometheus (#8195).
//
// So mirroring the fabric levels verbatim would have made this quieter than the
// code it replaces: today a fault is logged exactly once at Error, and a naive
// supervisor turns that into a periodic Warn plus Debug ticks. A permanent bind
// failure would become LESS visible while the issue was closed as fixed.
//
// The policy is therefore: ERROR on the first fault of a run, and ERROR again
// once the backoff reaches its cap — the point at which the fault is no longer
// plausibly transient — with Warn in between and Debug for the waits. A serve
// session that stayed up for `healthyServe` resets the run, so a recovered
// listener that faults again months later is loud again.
func (s *Server) supervisePrimaryListener(ctx context.Context, cfg primarySupervisorConfig) error {
	backoff := cfg.backoffBase
	firstOfRun := true
	escalatedAtCap := false
	// #8233: when the CURRENT run of consecutive EADDRINUSE failures began.
	// Zero means the last bind attempt was not EADDRINUSE, so an intermittent
	// collision that resolves cannot accumulate toward the deadline.
	var addrInUseSince time.Time

	for {
		if ctx.Err() != nil {
			return nil
		}
		lis, err := cfg.listen(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// #8233: EADDRINUSE is the one bind failure that says something
			// ELSE already owns the management port. Every other failure — a
			// permissions error, a missing VRF, a transient netlink fault — is
			// a different condition and stays supervised forever, which is what
			// the supervisor was built for.
			//
			// It is bounded rather than fatal on sight because the unit's own
			// restart timing makes it ROUTINELY transient: RestartSec=1 against
			// TimeoutStopSec=20 means the successor starts while the
			// predecessor may still hold the port. Failing immediately would
			// turn a slow shutdown into a restart loop, since Restart=on-failure
			// makes the fatal exit re-trigger the start. Whether it RESOLVES is
			// the only property that separates a restart overlap from a
			// steady-state duplicate, and a bounded window is how you measure
			// that.
			if errors.Is(err, syscall.EADDRINUSE) && cfg.addrInUseGrace > 0 {
				if addrInUseSince.IsZero() {
					addrInUseSince = time.Now()
				}
				if held := time.Since(addrInUseSince); held >= cfg.addrInUseGrace {
					// #14581: the grace expiring proves only that SOMEONE
					// holds the port, not that it is another xpfd. #8233's
					// fatal is sound only for a privileged holder (uid 0
					// or our own uid — what a second xpfd runs as). A
					// non-root holder (an SSH remote forward, a
					// compromised service uid, any unprivileged local
					// process) is a squatter: going fatal hands it a
					// persistent kill switch (Restart=on-failure loops
					// us) while it impersonates the management server.
					// An unattributed holder is likewise not evidence of
					// another xpfd. Both stay supervised and keep
					// alarming at ERROR instead of exiting.
					if owner, privileged := s.managementPortHolder(cfg); privileged {
						s.setListenState("", grpcFailed)
						slog.Error("management port is still held after waiting by a privileged process; another xpfd is already running — exiting rather than running with a dead management listener",
							"addr", s.addr, "waited", held.Round(time.Second),
							"grace", cfg.addrInUseGrace, "holder_uid", owner.UID, "err", err)
						return fmt.Errorf("%w: %s held for %s by uid %d: %w",
							ErrManagementPortHeld, s.addr, held.Round(time.Second), owner.UID, err)
					} else if owner.Found {
						slog.Error("management port is held by a NON-PRIVILEGED process — not another xpfd; staying up and retrying (the holder can impersonate the management server to local clients; remove it) — #14581",
							"addr", s.addr, "waited", held.Round(time.Second),
							"holder_uid", owner.UID, "err", err)
					} else {
						slog.Error("management port is still held after waiting but the holder could not be attributed — not exiting (an unattributed holder is not evidence of another xpfd); staying up and retrying — #14581",
							"addr", s.addr, "waited", held.Round(time.Second),
							"detail", owner.Detail, "err", err)
					}
					// Restart the grace window so the alarm repeats at
					// grace cadence rather than on every backoff tick,
					// and so a later privileged holder gets a full
					// window of its own before it can be fatal.
					addrInUseSince = time.Now()
				}
			} else {
				addrInUseSince = time.Time{}
			}
			s.setListenState("", grpcFailed)
			s.reportPrimaryFault("gRPC listener bind failed; will retry",
				err, backoff, cfg, &firstOfRun, &escalatedAtCap)
			if !sleepFabricBackoff(ctx, &backoff, cfg.backoffMax) {
				return nil
			}
			continue
		}
		// A successful bind ends any EADDRINUSE run: a later collision is a new
		// event and gets the full window again, rather than inheriting a
		// deadline from one that already resolved.
		addrInUseSince = time.Time{}

		// Record the effective serving address (post-clamp, post-bind) so
		// `show system services` reports what the listener actually bound, not
		// the requested --grpc-addr (#6385). lis.Addr() is authoritative (a
		// ":50051" wildcard clamp resolves to a concrete host:port). Re-set on
		// every successful re-bind so the state tracks reality across retries
		// rather than latching at Failed (#6401).
		s.setListenState(lis.Addr().String(), grpcListening)
		slog.Info("gRPC server listening", "addr", lis.Addr().String())

		start := time.Now()
		serveErr := cfg.serve(ctx, lis)
		// The listener is no longer serving either way, so clear the bound
		// address — a later console `show system services` must not report a
		// stale address for a dead server (#6401). serveUntilDone is shared
		// with the fabric listener, so this clear lives here and never in it.
		s.setListenState("", grpcFailed)

		if ctx.Err() != nil || serveErr == nil || errors.Is(serveErr, grpc.ErrServerStopped) {
			slog.Info("gRPC server stopped", "addr", s.addr)
			return nil
		}

		if time.Since(start) >= cfg.healthyServe {
			backoff = cfg.backoffBase
			firstOfRun = true
			escalatedAtCap = false
		}
		s.reportPrimaryFault("gRPC listener serve fault; will retry",
			serveErr, backoff, cfg, &firstOfRun, &escalatedAtCap)
		if !sleepFabricBackoff(ctx, &backoff, cfg.backoffMax) {
			return nil
		}
	}
}

// managementPortHolder attributes the holder of s.addr at the #8233
// fatal decision (#14581). privileged is true only when the holder was
// attributed AND is uid 0 or our own uid. A lookup error is folded into
// an unattributed owner: it must never read as privileged, or a broken
// /proc would reinstate the fatal-on-any-holder kill switch.
func (s *Server) managementPortHolder(cfg primarySupervisorConfig) (authz.ListenerOwner, bool) {
	check := cfg.holderCheck
	if check == nil {
		check = authz.LookupListenerOwnerForSupervisor
	}
	owner, err := check(s.addr)
	if err != nil {
		return authz.ListenerOwner{Detail: "holder lookup failed: " + err.Error()}, false
	}
	self := cfg.selfUID
	if self == 0 && cfg.holderCheck == nil {
		self = os.Getuid()
	}
	// When a test injects holderCheck without selfUID, self stays 0 and
	// Privileged still covers the uid-0 arm; the own-uid arm is driven
	// by setting selfUID explicitly.
	return owner, owner.Privileged(uint32(self))
}

// reportPrimaryFault applies the escalation policy described on
// supervisePrimaryListener and counts every ERROR-level report.
func (s *Server) reportPrimaryFault(
	msg string,
	err error,
	backoff time.Duration,
	cfg primarySupervisorConfig,
	firstOfRun *bool,
	escalatedAtCap *bool,
) {
	atCap := backoff >= cfg.backoffMax
	escalate := *firstOfRun || (atCap && !*escalatedAtCap)
	if atCap {
		*escalatedAtCap = true
	}
	*firstOfRun = false

	if escalate {
		s.primaryEscalations.Add(1)
		slog.Error(msg+" (the local gRPC control surface is DOWN: the remote cli, show, clear and commit are unavailable until it re-binds)",
			"addr", s.addr, "backoff", backoff, "at_backoff_cap", atCap, "err", err)
		return
	}
	slog.Warn(msg, "addr", s.addr, "backoff", backoff, "err", err)
}

// buildPrimaryServer constructs the primary (loopback) gRPC server with the
// #5278 login-class authorization chain. serveUntilDone registers the service,
// so this only builds the server — mirroring buildFabricServer, whose chain is
// deliberately DIFFERENT and must stay so:
//
//	primary (Run)                fabric (RunFabricListener)
//	principalUnary/Stream        fabricAuth* then fabricAllowlist*
//	  who is the local ACCOUNT     is this the peer NODE, and may it proxy this RPC
//
// A fabric peer has no uid on this host, so the principal gate would deny every
// cross-node call; a local login user holds no control-link PSK, so the fabric
// gate would deny every console call. Neither chain is a superset of the other
// and neither may be installed on the other listener.
func (s *Server) buildPrimaryServer() *grpc.Server {
	// #5883: no cluster peer ever dials this listener, so an inbound
	// x-peer-forwarded / xpf-no-peer marker here is forged by definition. Strip
	// both and promote NOTHING, so every handler on this listener sees the
	// markers absent and does the peer work it is supposed to do. The chain is
	// built by loopbackServerInterceptors so the WIRING is testable, not just
	// the interceptor.
	loopbackUnary, loopbackStream := loopbackServerInterceptors()
	// ORDER: the #5278 principal gate runs FIRST, so a caller whose login class
	// does not hold this RPC is refused before any request sanitisation runs on
	// its behalf. It mirrors the fabric chain's convention (authenticate, THEN
	// touch the markers) and is safe in the other direction too: the gate reads
	// the connection's accept-time identity, the method and the decoded
	// request — never metadata — so #5883's strip cannot change its verdict.
	unary := append([]grpc.UnaryServerInterceptor{s.principalUnaryInterceptor}, loopbackUnary...)
	stream := append([]grpc.StreamServerInterceptor{s.principalStreamInterceptor}, loopbackStream...)
	return grpc.NewServer(
		grpc.MaxHeaderListSize(primaryMaxHeaderListSize),
		grpc.MaxRecvMsgSize(maxRecvMsgSize),
		grpc.MaxSendMsgSize(maxSendMsgSize),
		grpc.MaxConcurrentStreams(maxConcurrentStreams), // #6552
		grpc.Creds(&primaryPeerCreds{s: s}),             // #19374: per-UID conn bound + single peer lookup
		grpc.InTapHandle(s.primaryInTapHandle),          // #19374: pre-body #5278 login-class gate
		grpc.ConnectionTimeout(primaryConnectionTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: primaryKeepaliveTime, Timeout: primaryKeepaliveTimeout}),
		// #5278: resolve the caller's identity ONCE per connection, at
		// connection setup, and authorize every RPC against it. TagConn runs on
		// grpc-go's per-connection goroutine, not its accept loop, so the
		// lookup is inline; see authz.go for why that differs from pkg/api.
		grpc.StatsHandler(&peerAuthStatsHandler{s: s}),
		grpc.ChainUnaryInterceptor(unary...),
		grpc.ChainStreamInterceptor(stream...),
		// #5849: the config-lock lifecycle is owned by a connection-scoped
		// stats.Handler (releases on ConnEnd), NOT a per-RPC interceptor that
		// tore the session down on any per-RPC cancellation.
		grpc.StatsHandler(&configLockStatsHandler{s: s}),
		grpc.StatsHandler(&primaryIdleStatsHandler{s: s}), // #19374: config-lock-aware idle reaper
	)
}

// serveUntilDone registers the service on srv, serves lis, and on ctx
// cancellation stops srv with a bounded graceful shutdown (stopGRPCServer). It
// is split out of Run so the shutdown path can be exercised over an in-memory
// listener in tests. The caller logs the "listening" transition (Run for the
// loopback listener, superviseFabricListener for the fabric listener) so the
// logged address is accurate for each listener; serveUntilDone stays quiet.
func (s *Server) serveUntilDone(ctx context.Context, srv *grpc.Server, lis net.Listener) error {
	pb.RegisterBpfrxServiceServer(srv, s)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(lis); err != nil {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	stopGRPCServer(srv, grpcStopTimeout)
	return nil
}

// Fabric-listener supervisor tuning (#5047). A transient bind or serve fault on
// the fabric listener used to be TERMINAL: a failed lc.Listen returned outright
// and the Serve goroutine only warned, so the caller (which starts the listener
// exactly once) permanently lost the network-exposed peer-proxy gRPC surface
// (monitor / peer-show / proxied-failover) until the whole cluster-comms
// lifecycle restarted. Single-fabric deployments had no fallback. The supervisor
// now retries a fault with a bounded exponential backoff while ctx is live.
const (
	// fabricListenerBackoffBase is the first retry delay after a fault.
	fabricListenerBackoffBase = 100 * time.Millisecond
	// fabricListenerBackoffMax caps the backoff so a persistent bind failure
	// keeps retrying at a bounded interval (no permanent give-up) without
	// spinning.
	fabricListenerBackoffMax = 5 * time.Second
	// fabricListenerHealthyServe is how long a Serve must stay up before the
	// supervisor treats it as a healthy session and resets the backoff to base.
	// A Serve that faults sooner keeps the backoff growing so a rapid
	// listen/serve flap does not reset to a tight retry.
	fabricListenerHealthyServe = 30 * time.Second
)

// fabricSupervisorConfig carries the fabric-listener supervisor seams (#5047).
// Production wires listen to the SO_REUSEADDR/REUSEPORT/SO_BINDTODEVICE
// ListenConfig and serve to buildFabricServer + serveUntilDone; tests inject a
// transient/persistent listen failure or a serve fault without a real socket.
type fabricSupervisorConfig struct {
	backoffBase  time.Duration
	backoffMax   time.Duration
	healthyServe time.Duration
	vrfDeviceFn  func() string
	listenForVRF func(ctx context.Context, vrfDevice string) (net.Listener, error)
	// listen creates a fresh listener bound to the fabric address.
	listen func(ctx context.Context) (net.Listener, error)
	// serve serves the fabric gRPC service on lis until it faults or ctx is
	// cancelled. It returns nil on a clean ctx-cancel shutdown and the serve
	// error otherwise (a genuine fault the supervisor should retry).
	serve func(ctx context.Context, lis net.Listener) error
}

// RunFabricListener supervises an additional gRPC listener on the fabric IP so
// the cluster peer can proxy monitor / show / failover requests. It blocks
// until ctx is cancelled; the caller starts it exactly once and the retry
// supervision is INTERNAL (#5047). vrfDevice may be empty for the default VRF,
// or e.g. "vrf-mgmt".
//
// #4122 + #4107 + #19221: the fabric listener is the ONLY network-exposed gRPC
// surface (the loopback Run() listener binds 127.0.0.1). Three layers protect
// it, all absent from the loopback listener, which runs the DIFFERENT #5278
// login-class chain instead (a fabric peer is a node, not a local login user —
// see buildPrimaryServer):
//  0. fabricInTapHandle (#19221) runs on HTTP/2 HEADERS before stream creation
//     or body buffering (alongside fabricMaxHeaderListSize, fabricMaxRecvMsgSize,
//     fabricMaxConcurrentStreams, and fabricBodyReceiveTimeout): rejects
//     body-independent auth failures (Unauthenticated) first, then non-allowlisted
//     method names (PermissionDenied) so forged tokens cannot force body
//     buffering on disallowed methods like Load or Commit.
//  1. fabricAuth* (#4107) AUTHENTICATES the caller with the control-link PSK
//     (HMAC token bound to method + decoded request digest + single-use mutation
//     replay cache) so an unauthenticated host on the shared control segment
//     cannot invoke ANY fabric RPC. Runs FIRST among interceptors.
//  2. fabricAllowlist* (#4122) AUTHORIZES only the read/monitor/failover RPCs
//     the peer legitimately proxies (including decoded-request checks for
//     SystemAction and ShowText); destructive RPCs (Commit/Delete/Rollback,
//     SystemAction{zeroize,reboot,halt,power-off}) are rejected with
//     PermissionDenied and never reach a handler.
func (s *Server) RunFabricListener(ctx context.Context, addr, vrfDevice string) {
	s.runFabricListener(ctx, addr, func() string { return vrfDevice })
}

// RunFabricListenerWithVRFDeviceFunc refreshes its binding on every listener
// attempt. The management VRF can become the correct binding while a comms
// epoch is retrying after startup.
func (s *Server) RunFabricListenerWithVRFDeviceFunc(ctx context.Context, addr string, vrfDeviceFn func() string) {
	if vrfDeviceFn == nil {
		vrfDeviceFn = func() string { return "" }
	}
	s.runFabricListener(ctx, addr, vrfDeviceFn)
}

func (s *Server) runFabricListener(ctx context.Context, addr string, vrfDeviceFn func() string) {
	s.superviseFabricListener(ctx, addr, "", fabricSupervisorConfig{
		backoffBase:  fabricListenerBackoffBase,
		backoffMax:   fabricListenerBackoffMax,
		healthyServe: fabricListenerHealthyServe,
		vrfDeviceFn:  vrfDeviceFn,
		listenForVRF: func(ctx context.Context, vrfDevice string) (net.Listener, error) {
			lc := net.ListenConfig{
				Control: func(network, address string, c syscall.RawConn) error {
					var err error
					c.Control(func(fd uintptr) {
						_ = unix.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEADDR, 1)
						_ = unix.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1)
						if vrfDevice != "" {
							err = unix.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, vrfDevice)
						}
					})
					return err
				},
			}
			return lc.Listen(ctx, "tcp", addr)
		},
		serve: func(ctx context.Context, lis net.Listener) error {
			// #16478: gate admission at Accept time, before grpc.Server
			// spawns per-connection goroutines/buffers. Nil gate (bare
			// &Server{} fixtures) passes through unwrapped.
			return s.serveUntilDone(ctx, s.buildFabricServer(), s.fabricBoundListener(lis))
		},
	})
}

// buildFabricServer constructs the fabric gRPC server with the #4107 auth +
// #4122 allowlist interceptor chains. serveUntilDone registers the service, so
// this only builds the server (mirrors Run()'s split).
func (s *Server) buildFabricServer() *grpc.Server {
	return grpc.NewServer(
		// #19221 (#16478 residual): enforce fabric-specific small inbound
		// header-list, message, and stream caps plus a pre-body InTapHandle so
		// unauthenticated or non-allowlisted callers cannot trigger 16 MiB
		// header or body buffering before the unary/stream interceptors run.
		// Outbound responses keep maxSendMsgSize so large peer
		// GetSessions/ShowText replies work.
		grpc.MaxHeaderListSize(fabricMaxHeaderListSize),
		grpc.MaxRecvMsgSize(fabricMaxRecvMsgSize),
		grpc.MaxSendMsgSize(maxSendMsgSize),
		grpc.MaxConcurrentStreams(fabricMaxConcurrentStreams),
		grpc.InTapHandle(s.fabricInTapHandle),
		// #16478: lifetime bounds complementing the Accept gate. Idle
		// (no outstanding RPC) connections — the preface-only flood shape —
		// are GOAWAY-drained after fabricMaxConnectionIdle; every
		// connection is drained after fabricMaxConnectionAge (+grace) even
		// if it ACKs keepalive pings. Neither fires while a stream is
		// outstanding, so long MonitorInterface streams are not severed;
		// at MaxConnectionAge an in-flight stream gets the grace window
		// and the peer proxy re-dials per operation.
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     fabricMaxConnectionIdle,
			MaxConnectionAge:      fabricMaxConnectionAge,
			MaxConnectionAgeGrace: fabricMaxConnectionAgeGrace,
		}),
		grpc.ConnectionTimeout(fabricConnectionTimeout),
		// #5883: peerMarker runs LAST in the chain on purpose —
		// ChainUnaryInterceptor invokes in order, so #4107 auth and the #4122
		// allowlist have both already accepted the call before the hop markers
		// are promoted to the in-process capability. An unauthenticated caller
		// on the fabric segment is rejected before anything is trusted.
		grpc.ChainUnaryInterceptor(s.fabricAuthUnaryInterceptor, s.fabricAllowlistUnaryInterceptor, peerMarkerUnaryInterceptor(true)),
		grpc.ChainStreamInterceptor(s.fabricAuthStreamInterceptor, s.fabricAllowlistStreamInterceptor, peerMarkerStreamInterceptor(true)),
		// #5849: same connection-scoped config-lock release contract as the
		// loopback server (a no-op for the fabric allowlist, which never admits
		// the config RPCs, but keeps the lifecycle uniform across both servers).
		grpc.StatsHandler(&configLockStatsHandler{s: s}),
	)
}

// superviseFabricListener is the fabric-listener supervision loop (#5047). It
// runs while ctx is live: bind a listener, serve it, and on a fault (bind
// failure OR a Serve error that is NOT the expected graceful shutdown) retry
// after a bounded exponential backoff. It resets the backoff to base after a
// Serve that stayed up at least cfg.healthyServe, so a persistent bind failure
// keeps retrying at cfg.backoffMax (no spin, no permanent give-up) while a rare
// one-off fault recovers quickly. It exits cleanly — no error-retry — on ctx
// cancellation or the expected grpc.ErrServerStopped. Per-address up/down
// health is published (setFabricListenerUp) and transitions are logged at
// Info/Warn; per-retry ticks stay at Debug.
func (s *Server) superviseFabricListener(ctx context.Context, addr, vrfDevice string, cfg fabricSupervisorConfig) {
	defer s.setFabricListenerUp(addr, false) // ensure health reads down once the supervisor exits
	backoff := cfg.backoffBase
	for {
		if ctx.Err() != nil {
			return
		}
		currentVRF := vrfDevice
		if cfg.vrfDeviceFn != nil {
			currentVRF = cfg.vrfDeviceFn()
		}
		var lis net.Listener
		var err error
		if cfg.listenForVRF != nil {
			lis, err = cfg.listenForVRF(ctx, currentVRF)
		} else {
			lis, err = cfg.listen(ctx)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("gRPC fabric listener bind failed; will retry",
				"addr", addr, "vrf", currentVRF, "backoff", backoff, "err", err)
			if !sleepFabricBackoff(ctx, &backoff, cfg.backoffMax) {
				return
			}
			continue
		}

		if s.setFabricListenerUp(addr, true) {
			slog.Info("gRPC fabric listener up", "addr", addr, "vrf", currentVRF)
		}
		start := time.Now()
		serveErr := cfg.serve(ctx, lis)
		s.setFabricListenerUp(addr, false)

		// Expected graceful shutdown: ctx cancelled (serveUntilDone returns nil)
		// or the server was intentionally stopped. Exit cleanly, no retry.
		if ctx.Err() != nil || serveErr == nil || errors.Is(serveErr, grpc.ErrServerStopped) {
			slog.Info("gRPC fabric listener stopped", "addr", addr, "vrf", currentVRF)
			return
		}

		// Genuine serve fault. A session that stayed up long enough is treated
		// as healthy, so the next fault retries from base instead of the
		// grown-out cap.
		if time.Since(start) >= cfg.healthyServe {
			backoff = cfg.backoffBase
		}
		slog.Warn("gRPC fabric listener serve fault; will retry",
			"addr", addr, "vrf", currentVRF, "backoff", backoff, "err", serveErr)
		if !sleepFabricBackoff(ctx, &backoff, cfg.backoffMax) {
			return
		}
	}
}

// sleepFabricBackoff waits out the current backoff (or ctx cancel), then doubles
// it up to backoffMax for the next fault. It returns false if ctx was cancelled
// during the wait (the caller must exit) and true if the wait elapsed. The
// per-tick wait is logged at Debug so a persistent bind failure does not flood
// Info (logging rules: transitions at Info/Warn, ticks at Debug).
func sleepFabricBackoff(ctx context.Context, backoff *time.Duration, backoffMax time.Duration) bool {
	d := *backoff
	next := d * 2
	if next > backoffMax {
		next = backoffMax
	}
	*backoff = next
	slog.Debug("gRPC fabric listener backoff wait", "delay", d)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// setFabricListenerUp records the fabric listener's up/down health for addr and
// reports whether the state CHANGED, so the caller logs a transition exactly
// once (#5047). A status surface can read the published state via
// FabricListenerUp / FabricListenerHealth.
func (s *Server) setFabricListenerUp(addr string, up bool) (changed bool) {
	s.fabricListenerMu.Lock()
	defer s.fabricListenerMu.Unlock()
	if s.fabricListenerUp == nil {
		s.fabricListenerUp = make(map[string]bool)
	}
	prev, existed := s.fabricListenerUp[addr]
	changed = !existed || prev != up
	s.fabricListenerUp[addr] = up
	return changed
}

// FabricListenerUp reports whether the fabric listener bound to addr is
// currently serving (#5047). It returns false for an unknown address (never
// started, or torn down).
func (s *Server) FabricListenerUp(addr string) bool {
	s.fabricListenerMu.Lock()
	defer s.fabricListenerMu.Unlock()
	return s.fabricListenerUp[addr]
}

// FabricListenerHealth returns a snapshot of every supervised fabric listener's
// up/down state, keyed by bind address (#5047), for a status/CLI surface.
func (s *Server) FabricListenerHealth() map[string]bool {
	s.fabricListenerMu.Lock()
	defer s.fabricListenerMu.Unlock()
	out := make(map[string]bool, len(s.fabricListenerUp))
	for addr, up := range s.fabricListenerUp {
		out[addr] = up
	}
	return out
}

// fabricAllowedUnaryMethods is the fail-closed allowlist (#4122) of unary RPCs
// the cluster fabric listener serves. Every entry is a method the local node
// actually proxies to its peer over the fabric link — see the
// dialPeer()->NewBpfrxServiceClient call sites in server_show_forwarding.go
// (ShowText), server_sessions.go (GetSessions, GetSessionSummary,
// GetZonePairSummary, ClearSessions), and server_diag.go dialPeer() itself
// (GetStatus health probe). Any unary method NOT in this set is rejected with
// PermissionDenied — so Commit, Delete, Rollback, and the whole config-mode
// surface are unreachable on the network-exposed fabric IP.
//
// ShowText is deliberately absent for the SAME reason (#9059): it multiplexes
// ~127 topics behind one method, so a method-name allowlist that included it
// would admit `route-all`, `security-log`, `commit-history`, the `nat-*-detail`
// topics and the `test-policy:` policy simulator — while the only topic either
// peer-proxy call site ever sends is "chassis-forwarding". It is gated
// separately, by request-topic, in isFabricSafeShowText.
//
// SystemAction is deliberately absent: it multiplexes fabric-safe cross-node
// cluster-failover with destructive node actions (zeroize/reboot/halt/
// power-off) under ONE gRPC method, so a method-name allowlist that included it
// would still expose zeroize. It is gated separately, by request-action, in
// isFabricSafeSystemAction.
var fabricAllowedUnaryMethods = map[string]bool{
	pb.BpfrxService_GetStatus_FullMethodName:          true,
	pb.BpfrxService_GetSessions_FullMethodName:        true,
	pb.BpfrxService_GetSessionSummary_FullMethodName:  true,
	pb.BpfrxService_GetZonePairSummary_FullMethodName: true,
	pb.BpfrxService_ClearSessions_FullMethodName:      true,
}

// fabricAllowedStreamMethods is the fail-closed allowlist (#4122) of streaming
// RPCs the fabric listener serves. Only MonitorInterface is proxied
// (proxyMonitorInterface in server_diag.go).
var fabricAllowedStreamMethods = map[string]bool{
	pb.BpfrxService_MonitorInterface_FullMethodName: true,
}

// parseProxiedFailoverAction is the single source of truth for what a
// well-formed, peer-proxied cross-node cluster-failover SystemAction looks like.
// It parses the two — and only two — request-action forms that a node
// legitimately proxies to its peer over the fabric (the proxyPeerSystemAction
// call sites in server_diag.go):
//
//	"cluster-failover-data:node<N>"    -> (rgID=-1, nodeID=N, ok)  [all data RGs]
//	"cluster-failover:<rgID>:node<N>"  -> (rgID, nodeID=N, ok)
//
// It returns ok=false — fail-closed — for any other action, a missing/empty
// node target, a non-numeric rgID or nodeID, a trailing garbage suffix
// (e.g. "cluster-failover:1:node1:node2"), or a nodeID outside the supported
// cluster range (0/1). It delegates the parse to clusterfailover.ParseAction —
// the SAME grammar the loopback handler (server_diag_system_action.go) runs —
// so the fabric interceptor gate and the handler can never disagree on which
// failover actions are well-formed.
//
// Why the range check matters on the interceptor: the handler proxy-dials the
// peer whenever targetNode != local BEFORE rejecting an out-of-range/garbage
// node as forwarded-not-local / InvalidArgument. A loose HasPrefix/Contains
// gate would let a malformed action (e.g. "cluster-failover:1:node99") reach
// that outbound-dial path, letting an unauthenticated fabric client drive
// avoidable proxy dials + connection churn. Strict parsing here denies the
// malformed action at the interceptor (PermissionDenied) so it never reaches
// the handler.
func parseProxiedFailoverAction(action string) (rgID, nodeID int, ok bool) {
	// Delegate the parse to the SAME strict grammar the loopback handler uses
	// (pkg/clusterfailover) so the fabric interceptor gate and the handler can
	// never disagree about which failover action strings are well-formed
	// (#5810, #5851). Only the two node-targeted forms are proxyable over the
	// fabric; the plain RG failover and reset forms are valid but local-only.
	op, err := clusterfailover.ParseAction(action)
	if err != nil {
		return 0, 0, false
	}
	switch op.Kind {
	case clusterfailover.KindRGFailoverNode:
		return op.RG, op.Node, true
	case clusterfailover.KindDataFailover:
		// rgID = -1 sentinel: all data redundancy groups (the historical
		// contract this helper's callers depend on).
		return -1, op.Node, true
	default:
		return 0, 0, false
	}
}

// isFabricSafeSystemAction reports whether a SystemAction request carries a
// narrowly scoped operation a peer legitimately proxies over the fabric:
// well-formed cross-node failover or the exact persistent-NAT clear action.
//
// Failover rebalances redundancy-group ownership, while clearing persistent NAT
// revokes the cluster's replicated binding state. Both are peer-coordination
// operations within the fabric trust boundary. Every other action — zeroize,
// reboot, halt, power-off, local-only clear-* / cluster-failover-reset verbs,
// and malformed failover suffixes — is denied on the fabric listener. Node-local
// execution via the trusted loopback listener is unaffected.
//
// This is the nested-action choice over a blanket SystemAction exclusion:
// excluding SystemAction entirely would break peer-coordinated failover and NAT
// clear, while admitting only these exact forms keeps node-lifecycle actions
// (zeroize/reboot/...) off the fabric surface.
func isFabricSafeSystemAction(req interface{}) bool {
	sa, ok := req.(*pb.SystemActionRequest)
	if !ok {
		return false
	}
	if sa.GetAction() == "clear-persistent-nat" {
		return true
	}
	_, _, ok = parseProxiedFailoverAction(sa.GetAction())
	return ok
}

// fabricAllowlistUnaryInterceptor fail-closes unary RPCs on the cluster fabric
// listener (#4122): only peer-proxied read/monitor RPCs
// (fabricAllowedUnaryMethods), cross-node failover and persistent-NAT clear
// SystemAction actions (isFabricSafeSystemAction), and the proxied ShowText topic
// (isFabricSafeShowText, #9059) are served; every other method is rejected with
// PermissionDenied before the handler runs. The loopback
// listener does NOT install this interceptor and keeps the full service.
func (s *Server) fabricAllowlistUnaryInterceptor(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
	if fabricAllowedUnaryMethods[info.FullMethod] {
		return handler(ctx, req)
	}
	if info.FullMethod == pb.BpfrxService_SystemAction_FullMethodName && isFabricSafeSystemAction(req) {
		return handler(ctx, req)
	}
	// #9059: same shape as the line above — a multiplexing method admitted by
	// request content rather than by name.
	if info.FullMethod == pb.BpfrxService_ShowText_FullMethodName && isFabricSafeShowText(req) {
		return handler(ctx, req)
	}
	// #9042: network-exposed and attacker-paced. Keyed on the METHOD, which is
	// a bounded set (the allowlist's complement over the service's own method
	// names), so the key space cannot be grown by a caller.
	if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricMethod, info.FullMethod); emit {
		slog.Warn("fabric gRPC listener denied non-allowlisted method",
			"method", info.FullMethod, "suppressed_since_last", suppressed,
			"denials_total", denyaudit.Total(denyaudit.SurfaceFabricMethod))
	} else {
		slog.Debug("fabric gRPC listener denied non-allowlisted method", "method", info.FullMethod)
	}
	return nil, status.Errorf(codes.PermissionDenied, "method %s is not permitted on the cluster fabric listener", info.FullMethod)
}

// fabricAllowlistStreamInterceptor fail-closes streaming RPCs on the fabric
// listener (#4122): only MonitorInterface (fabricAllowedStreamMethods) is
// served; every other stream is rejected with PermissionDenied.
func (s *Server) fabricAllowlistStreamInterceptor(srv interface{}, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if fabricAllowedStreamMethods[info.FullMethod] {
		return handler(srv, ss)
	}
	// #9042: as above, on the streaming interceptor.
	if emit, suppressed := denyaudit.Note(denyaudit.SurfaceFabricStream, info.FullMethod); emit {
		slog.Warn("fabric gRPC listener denied non-allowlisted stream method",
			"method", info.FullMethod, "suppressed_since_last", suppressed,
			"denials_total", denyaudit.Total(denyaudit.SurfaceFabricStream))
	} else {
		slog.Debug("fabric gRPC listener denied non-allowlisted stream method", "method", info.FullMethod)
	}
	return status.Errorf(codes.PermissionDenied, "stream method %s is not permitted on the cluster fabric listener", info.FullMethod)
}
