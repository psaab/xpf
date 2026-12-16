// Package cli implements the Junos-style interactive CLI for xpf.
package cli

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/chzyer/readline"
	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/bootstrapshow"
	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/clockskew"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	ddnspkg "github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/dhcprelay"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/feeds"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/fwdstatus"
	"github.com/psaab/xpf/pkg/geoip"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/hostinbound"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/lldp"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/natpoolalarm"
	"github.com/psaab/xpf/pkg/osident"
	"github.com/psaab/xpf/pkg/pcp"
	"github.com/psaab/xpf/pkg/policymatch"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/psaab/xpf/pkg/sysservices"
	"github.com/psaab/xpf/pkg/tailscale"
	"github.com/psaab/xpf/pkg/upgrade"
	"github.com/psaab/xpf/pkg/vrrp"
)

// CLI is the interactive command-line interface.
type CLI struct {
	rl *readline.Instance
	// historyFile is the on-disk (filtered) readline history path, set by
	// Run; recorded via cliterm.RecordHistoryLine on each submitted line.
	historyFile string
	// readLineFn overrides rl.Readline for the multi-line terminal-input
	// paths. It is a TEST SEAM, nil in production: the `load ... terminal`
	// read loop is a security-relevant control flow (a Ctrl-C-aborted paste
	// must not be applied, #6548) and it was unguarded for exactly as long as
	// it had no injectable input. See readLine below.
	readLineFn        func() (string, error)
	store             *configstore.Store
	dp                cliRuntime
	eventBuf          *logging.EventBuffer
	eventReader       *logging.EventReader
	routing           *routing.Manager
	frr               *frr.Manager
	ipsec             *ipsec.Manager
	dhcp              *dhcp.Manager
	dhcpRelay         *dhcprelay.Manager
	cluster           *cluster.Manager
	rpmResultsFn      func() []*rpm.ProbeResult
	ipmonStatusFn     func() []ipmon.PolicyStatus
	bmpStatusFn       func(includeProvenance bool, limit int) bmp.StatusSnapshot
	forwardingMgrFn   func() *forwarding.Manager
	geoipStatusFn     func() geoip.Status
	geoipLookupFn     func(netip.Addr) geoip.LookupResult
	geoipViewFn       func() geoip.LookupView
	tailscaleStatusFn func() tailscale.Status
	natPoolAlarmsFn   func() []natpoolalarm.ActiveAlarm
	// natPoolExhaustionAlarmsFn returns the active NAT pool-exhaustion
	// alarms (#9902 F-026). Nil when no monitor is wired.
	natPoolExhaustionAlarmsFn func() []natpoolalarm.ActiveExhaustionAlarm
	// clockSkewAlarmsFn returns daemon-resident pre-break fabric-auth clock
	// alarms for `show system alarms` (#10025). Nil when no monitor is wired.
	clockSkewAlarmsFn           func() []clockskew.ActiveAlarm
	fabricAuthUnarmedAlarmFn    func() string
	peerSnapshotProtocolAlarmFn func() string
	// deltaSchemaWithheldFn returns the daemon's #7194/#16753 withheld-batch
	// count for `show chassis cluster statistics`. Nil when unwired.
	deltaSchemaWithheldFn func() uint64
	feedsFn               func() map[string]feeds.FeedInfo
	feedsAckFn            func(feed string, candidateID uint64, candidateHash, baselineHash string, oldCount, newCount int, actor, reason string) error
	// feedOverlayFn returns the live dynamic-address feed-prefix overlay
	// (#3105): an address-name -> union-of-live-feed-CIDR-strings map, the same
	// source the REST/gRPC simulators consume (daemon SnapshotForBindings). The
	// local `show security match-policies` / `test policy` simulators pass this
	// into policymatch so a feed-backed address-name resolves to its live CIDRs
	// on-box, matching what the dataplane enforces. Nil (CLI spawned outside the
	// daemon, or no feed manager) means no overlay — exactly the pre-#3105
	// behavior (feed-backed names resolve to static content only).
	feedOverlayFn      func() map[string][]string
	lldpNeighborsFn    func() lldp.NeighborSnapshot
	ddnsStatsFn        func() *dhcpserver.DDNSStats
	ddnsOwnedRecordsFn func() []dhcpserver.DDNSOwnedRecordView
	pcpStatsFn         func() *pcp.Stats
	pcpLeasesFn        func() []pcp.LeaseInfo
	pcpClearFn         func(inside netip.Addr) int
	natConsistencyFn   func() (*dpuserspace.NATConsistencyReportWire, error)
	natTestLoggingFn   func() (string, error)
	// dhcpServerFn builds the dhcpserver.Manager used by `show dhcp server`
	// (#5967). Production leaves it nil → dhcpserver.New(); a test seam injects a
	// manager pointed at a controlled Kea lease-file set so the degraded-source
	// banner (parity with the gRPC handler) can be exercised without /var/lib/kea.
	dhcpServerFn func() *dhcpserver.Manager
	// #2691 P2: Surface A (router/interface-address) DDNS status sources for
	// `show services dynamic-dns [detail]`.
	surfaceADDNSStatsFn  func() *ddnspkg.SurfaceAStats
	surfaceADDNSStatusFn func() []ddnspkg.SurfaceAStatusView
	lbStateFn            func() lb.StateSnapshot
	lbAgentsFn           func() []lb.AgentInfo
	// surfaceADDNSForceFn is the operator force-now / check-now verb for
	// `request system dynamic-dns update|check` (#3276). It arms the Surface A
	// force latch + nudges an immediate reconcile (force=true) or only nudges a
	// re-observe pass (force=false), honoring the per-RG owner gate. Returns
	// (ok, message). Nil when the manager is absent (NoDataplane).
	surfaceADDNSForceFn func(force bool) (bool, string)
	// flowCollectorHealthFn surfaces live per-collector NetFlow v9 / IPFIX
	// write-health for `show flow-monitoring statistics` (#2464). Nil
	// leaves the show reporting "no flow export configured".
	flowCollectorHealthFn func() []flowexport.ExporterCollectorHealth
	// flowExportTestFn triggers an on-demand diagnostic test flow export for
	// `request services flow-monitoring test-export` (#19588).
	flowExportTestFn func() ([]flowexport.TestExportResult, error)
	// ratesFn reads the rolling in-memory interface rate history ring for
	// `show interfaces rates [1s|1m]` (#19588).
	ratesFn func(window time.Duration, iface string) RatesSnapshot
	// listenersFn returns the EFFECTIVE (post-clamp, post-bind) management
	// listener addresses `show system services` reports (#6385). The daemon
	// wires it to Daemon.effectiveListeners — the SAME snapshot the remote gRPC
	// renderer reads — so the local console and the remote `cli` can never
	// disagree. Nil when the CLI is spawned outside the daemon (offline recovery
	// / unit test): showSystemServices falls back to the documented loopback
	// defaults.
	listenersFn func() sysservices.Listeners
	// sshdStateFn is a test seam for the unmanaged-SSH state row. Production
	// reads sshd through the shared sysservices probe.
	sshdStateFn func() sysservices.SSHDState
	// bootstrapImportFn returns the recorded day-0 / bootstrap config-import
	// outcome for `show system bootstrap-import` (#6496). The daemon wires it
	// to Daemon.BootstrapImportSnapshot — the SAME snapshot /health and the
	// gRPC ShowText path read. Nil in a `cli` spawned outside the daemon,
	// where the command reports that no outcome has been recorded.
	bootstrapImportFn func() bootstrapshow.Snapshot
	// kernelUpgradeStatusFn returns the #1930 kernel-channel state for
	// `show system kernel-upgrade` (#6495). The daemon wires the same reader
	// the gRPC path uses, so the console and the remote `cli` cannot disagree
	// about a node mid-roll. Nil outside the daemon, where the command reports
	// an idle channel.
	kernelUpgradeStatusFn func() upgrade.ChannelStatus
	// hostInboundAppliedFn returns the #7181/#17323 APPLIED state of the
	// host-inbound nftables surface (`inet xpf_hostinbound`), wired to
	// Daemon.HostInboundApplied so `show security zones [detail]` on the
	// console reports the same applied-vs-desired verdict as REST and gRPC.
	// Nil outside the daemon (unit tests / offline CLI), where it renders
	// nothing rather than claiming "not-established".
	hostInboundAppliedFn func() hostinbound.Applied
	hostname             string
	username             string
	uid                  int
	// userClass is the RBAC login class (#6701, #16071). Guarded by
	// userClassMu: the daemon re-resolves it when the active config
	// changes while the console is running commands, so readers must
	// not touch the bare field — use UserClass(). Written only via
	// SetUserClass.
	userClass   string
	userClassMu sync.RWMutex
	// refreshUserClassFn, when wired by the daemon, re-resolves
	// userClass from the CURRENT active config (#16071). Nil outside
	// the daemon (standalone/tests): no re-resolution, the class set
	// at startup (or unset legacy mode) stands.
	refreshUserClassFn func()
	// configOwned records that THIS CLI session itself passed the gated
	// `configure` verb and holds (or held) the local config lock under
	// localConfigSessionID (#14986). dispatch must not infer ownership
	// from the store-global InConfigMode flag, which any other surface's
	// session flips.
	// Guarded by configOwnedMu because Run's signal goroutine invokes
	// releaseLocalConfigureOnInterrupt concurrently with dispatch/EOF
	// updates (#17838). All access must use the accessors below.
	configOwned   bool
	configOwnedMu sync.Mutex
	// pendingPipeSuffix carries the output-pipe suffix that cliterm.SplitPipe
	// removed, so the #7172 command gate can match the command as the operator
	// typed it. Junos counts the pipe as part of the command, and a gate that
	// cannot see past `|` cannot restrict `show configuration | save /tmp/x`.
	//
	// Set by dispatchWithPipe around its recursive dispatch and restored on
	// unwind; it is never read outside that window. For a multi-pipe chain
	// each recursive frame prepends its stage, so the value at the
	// innermost frame is the full chain in original order (#14714). A
	// field rather than a parameter because dispatchOperational has five
	// callers and the suffix is relevant to exactly one of them.
	pendingPipeSuffix string
	// pipeOrigStdout records the outermost real stdout before dispatchWithPipe
	// swaps os.Stdout to an internal filter pipe (#20141), so binary output
	// guards can still tell whether the real terminal sits behind the pipe.
	pipeOrigStdout *os.File
	// renderSnapshots15995 carries the deep-copy tree snapshots the
	// authorization gate priced for the in-flight config-read dispatch
	// (#15995 fold): handlers render from these exact snapshots so the
	// priced generation is the rendered generation. Set by the gate
	// (permissions_config_read_14707.go) at dispatch entry, cleared when
	// the dispatch returns. Keys: "active", "candidate", "slot",
	// "other". Presence (a non-nil map) records that a snapshot was
	// captured even when its tree is absent (nil): handlers render the
	// priced absence, never re-resolve the live store (fold 3).
	renderSnapshots15995 map[string]*config.ConfigTree
	// renderPath15995 is the exact path the gate priced for the
	// in-flight dispatch (config-mode edit-cursor fold included), and
	// renderComparePath15995 its compare twin. Handlers render the
	// priced path, not a re-read cursor (fold 3 PATH-TOCTOU).
	renderPath15995        []string
	renderComparePath15995 []string
	renderNodeID15995      int
	renderNodeIDSet15995   bool
	// renderSlotErr16613 is the rollback slot error captured with the
	// priced snapshots above (#16613, carried inside RollbackCapture
	// since #17215): the gates price a nil slot tree as "renders
	// nothing", so the slot error travels with the stash and each
	// handler returns it before rendering — otherwise a missing slot
	// renders as an empty or "[no changes]" compare for classed
	// console users.
	renderSlotErr16613 error
	// renderActiveCfg carries the compiled active config captured alongside
	// the priced tree snapshot for compiled-config system views
	// (`show system users`, `show system internet-options`), so handlers
	// render the exact generation authorized (#19274).
	renderActiveCfg    *config.Config
	renderActiveCfgSet bool
	version            string
	startTime          time.Time

	vrrpMgr *vrrp.Manager
	raMgr   *ra.Manager
	// raStatusFn is a test seam overriding raMgr.Status() in console RA
	// rendering tests without requiring live ICMPv6 sockets.
	raStatusFn func() []ra.SenderInfo

	// fwdSampler supplies 5s/1m/5m CPU windows to
	// `show chassis forwarding` (#881).  Nil when no sampler is
	// wired — Build() falls back to all-invalid windows.
	fwdSampler *fwdstatus.Sampler

	// applyConfigFn is the daemon's full reconcile callback used by
	// non-commit paths (e.g. confirm/rollback). For commits, the CLI
	// prefers commitFn / commitConfirmedFn so the commit→apply pair
	// is atomic under the daemon's apply semaphore (#846). When
	// commitFn is nil (CLI spawned outside daemon), the CLI falls
	// back to store.Commit() + applyConfigFn, and ultimately to
	// applyToDataplane when neither is wired.
	applyConfigFn func(*config.Config)
	// #846: atomic commit+apply callbacks. When set, handleCommit
	// routes through these instead of calling store.Commit directly.
	// Same callback the HTTP/gRPC handlers use, so commits from all
	// three paths serialize against each other.
	commitFn          func(ctx context.Context, comment string) (*config.Config, error)
	commitConfirmedFn func(ctx context.Context, minutes int) (*config.Config, error)

	// factoryResetFn routes `request system zeroize` through the DAEMON's
	// coordinated factory-reset transaction (#5871) — the SAME gate the gRPC
	// zeroize path uses (grpcapi.Config.ZeroizeFn -> daemon.factoryReset). It
	// acquires the daemon's apply semaphore (draining any in-flight apply,
	// blocking a concurrent one) and enters the terminal reset generation BEFORE
	// the wipe closure runs, so no concurrent/subsequent commit / HA-sync /
	// reconcile re-persists the erased .configdb SSOT or re-renders the wiped
	// secrets (frr.conf / swanctl PSKs / Kea / login accounts). The wipe closure
	// it receives is the shared factoryreset.PerformZeroizeWipe primitive (via the
	// zeroizeFullWipe seam), so the console and gRPC paths run an identical,
	// single-source-of-truth reset under identical fencing. Nil ONLY when the CLI
	// is spawned OUTSIDE the daemon (offline recovery / unit test): there is no
	// running reconcile loop to race, so performConsoleZeroize falls back to an
	// ungated direct wipe, mirroring grpcapi.runZeroize's zeroizeFn==nil path.
	factoryResetFn func(ctx context.Context, wipe func() error) error

	// Fabric peer dialing for cluster-wide queries (fab0 + optional fab1).
	fabricPeerAddrFn  func() []string
	fabricVRFDeviceFn func() string
	// fabricAuthKeyFn resolves the #4107 control-link PSK the CLI attaches to
	// peer fabric dials (dialPeer). Nil in production, where fabricAuthKey()
	// falls back to the cluster manager's live key; a test seam sets it
	// directly so tests need not construct a keyed cluster.Manager (#5324).
	fabricAuthKeyFn func() []byte
	// fabricPeerPort overrides the peer gRPC port (default 50051 when 0). A
	// test seam so dialPeer can target an ephemeral loopback fabric server.
	fabricPeerPort     int
	peerSystemActionFn func(ctx context.Context, req *pb.SystemActionRequest) (string, error)

	// Monitor security flow state (per-CLI-session).
	monitorFlow *monitorFlowState

	// Command cancellation: Ctrl-C during a running external command cancels it.
	// commitCancel is a SEPARATE slot used by handleCommit so an
	// external-command cancel and a commit cancel can never displace
	// each other (the slots are single-writer per call site).
	cmdMu        sync.Mutex
	cmdCancel    context.CancelFunc
	commitCancel context.CancelFunc
}

// New creates a new CLI.
func New(store *configstore.Store, dp cliRuntime, eventBuf *logging.EventBuffer, eventReader *logging.EventReader, rm *routing.Manager, fm *frr.Manager, im *ipsec.Manager, dm *dhcp.Manager, dr *dhcprelay.Manager, cm *cluster.Manager) *CLI {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "xpf"
	}
	// #6701: the shell prompt identity comes from the KERNEL (real uid ->
	// passwd), never from $USER. The prompt is display-only — RBAC is carried
	// by userClass, set by the daemon through SetUserClass — but a prompt
	// sourced from a caller-controlled environment variable renders whatever
	// the caller typed, so `USER=root cli` printed a root prompt to a
	// read-only operator and to anyone reading over their shoulder. An
	// unresolvable identity renders as `uid-<n>` rather than a fabricated
	// plausible account name.
	identity := osident.Current()
	username := identity.String()

	return &CLI{
		store:       store,
		dp:          dp,
		eventBuf:    eventBuf,
		eventReader: eventReader,
		routing:     rm,
		startTime:   time.Now(),
		frr:         fm,
		ipsec:       im,
		dhcp:        dm,
		dhcpRelay:   dr,
		cluster:     cm,
		hostname:    hostname,
		username:    username,
		uid:         identity.UID,
	}
}

func (c *CLI) applyResult() *dataplane.ApplyResult {
	if c == nil {
		return nil
	}
	return dataplane.LastApplyResultOf(c.dp)
}

func (c *CLI) dataplaneLoaded() bool {
	return c != nil && c.dp != nil && c.dp.IsLoaded()
}

// SetForwardingSampler wires the pkg/fwdstatus Sampler into the CLI
// so `show chassis forwarding` can read 5s/1m/5m CPU windows.
// Pass nil to disable windowed CPU display (Build falls back to
// all-invalid columns and the formatter prints `-`).
func (c *CLI) SetForwardingSampler(s *fwdstatus.Sampler) {
	c.fwdSampler = s
}

// SetRPMResultsFn sets a callback for retrieving live RPM probe results.
func (c *CLI) SetRPMResultsFn(fn func() []*rpm.ProbeResult) {
	c.rpmResultsFn = fn
}

// SetIPMonStatusFn sets a callback for retrieving live ip-monitoring
// policy status (#1827).
func (c *CLI) SetIPMonStatusFn(fn func() []ipmon.PolicyStatus) {
	c.ipmonStatusFn = fn
}

// SetLBStateFn sets a callback for retrieving live Maglev L4 load-balancer
// state for `show services load-balancer` (#19580).
func (c *CLI) SetLBStateFn(fn func() lb.StateSnapshot) {
	c.lbStateFn = fn
}

// SetLBAgentsFn sets a callback for retrieving registered load-balancer health
// agents for `show services load-balancer agents` (#19580).
func (c *CLI) SetLBAgentsFn(fn func() []lb.AgentInfo) {
	c.lbAgentsFn = fn
}

// SetBMPStatusFn sets a callback for retrieving RFC 7854 BMP receiver status (#19579).
func (c *CLI) SetBMPStatusFn(fn func(includeProvenance bool, limit int) bmp.StatusSnapshot) {
	c.bmpStatusFn = fn
}

// SetForwardingMgrFn sets a callback returning the intent-based forwarding-groups manager (#19579).
func (c *CLI) SetForwardingMgrFn(fn func() *forwarding.Manager) {
	c.forwardingMgrFn = fn
}

// SetGeoIPFns sets callbacks for retrieving live GeoIP status and lookups (#19584).
func (c *CLI) SetGeoIPFns(statusFn func() geoip.Status, lookupFn func(netip.Addr) geoip.LookupResult) {
	c.geoipStatusFn = statusFn
	c.geoipLookupFn = lookupFn
}

// SetGeoIPViewFn sets the atomic GeoIP LookupView callback for local CLI
// policy simulation (`show security match-policies` and `test policy`, #19639).
func (c *CLI) SetGeoIPViewFn(fn func() geoip.LookupView) {
	c.geoipViewFn = fn
}

// SetNATPoolAlarmsFn sets a callback for retrieving the active NAT
// pool-utilization alarms surfaced by `show security alarms` (#2079).
func (c *CLI) SetNATPoolAlarmsFn(fn func() []natpoolalarm.ActiveAlarm) {
	c.natPoolAlarmsFn = fn
}

// SetNATPoolExhaustionAlarmsFn sets a callback for retrieving the active NAT
// pool-exhaustion alarms surfaced by `show security alarms` (#9902 F-026).
func (c *CLI) SetNATPoolExhaustionAlarmsFn(fn func() []natpoolalarm.ActiveExhaustionAlarm) {
	c.natPoolExhaustionAlarmsFn = fn
}

// SetClockSkewAlarmsFn sets a callback for retrieving daemon-resident
// fabric-auth clock alarms surfaced by `show system alarms` (#10025).
func (c *CLI) SetClockSkewAlarmsFn(fn func() []clockskew.ActiveAlarm) {
	c.clockSkewAlarmsFn = fn
}

// SetPeerSnapshotProtocolAlarmFn wires the daemon-resident snapshot-protocol
// deferral alarm into `show system alarms`.
func (c *CLI) SetPeerSnapshotProtocolAlarmFn(fn func() string) {
	c.peerSnapshotProtocolAlarmFn = fn
}

// SetFabricAuthUnarmedAlarmFn wires the daemon-resident fabric-auth downgrade
// alarm into `show system alarms`.
func (c *CLI) SetFabricAuthUnarmedAlarmFn(fn func() string) {
	c.fabricAuthUnarmedAlarmFn = fn
}

// SetDeltaSchemaWithheldFn wires the daemon's #7194 withheld-batch counter
// into `show chassis cluster statistics` (#16753).
func (c *CLI) SetDeltaSchemaWithheldFn(fn func() uint64) {
	c.deltaSchemaWithheldFn = fn
}

// SetFeedsFn sets a callback for retrieving live dynamic address feed status.
func (c *CLI) SetFeedsFn(fn func() map[string]feeds.FeedInfo) {
	c.feedsFn = fn
}

// SetFeedsAckFn wires the in-process dynamic-address shrink acknowledgement.
func (c *CLI) SetFeedsAckFn(fn func(feed string, candidateID uint64, candidateHash, baselineHash string, oldCount, newCount int, actor, reason string) error) {
	c.feedsAckFn = fn
}

// SetFeedOverlayFn sets a callback for retrieving the live dynamic-address
// feed-prefix overlay (#3105) consumed by the local `show security
// match-policies` / `test policy` simulators. The callback returns the same
// address-name -> union-of-feed-CIDRs map the REST/gRPC simulators use
// (daemon feedSnapshotsForConfig -> feeds.Manager.SnapshotForBindings), read
// from daemon-local state — no control-socket call. Nil leaves the local
// simulators overlay-free (feed-backed names resolve to static content only).
func (c *CLI) SetFeedOverlayFn(fn func() map[string][]string) {
	c.feedOverlayFn = fn
}

// feedOverlay returns the live feed-prefix overlay for the policy simulators,
// or nil when no provider is wired (CLI spawned outside the daemon) — nil is a
// valid policymatch.Query.FeedOverlay (no feed enforcement), so the caller
// behaves exactly as before #3105.
func (c *CLI) feedOverlay() map[string][]string {
	if c == nil || c.feedOverlayFn == nil {
		return nil
	}
	return c.feedOverlayFn()
}

// matchLive assembles shared Live inputs (#17198).
func (c *CLI) matchLive(cfg *config.Config) policymatch.Live {
	live := policymatch.Live{FeedOverlay: c.feedOverlay(), PolicyInactiveForFn: c.policyInactiveForFn(cfg)}
	if c != nil {
		if c.feedsFn != nil {
			live.Feeds = policymatch.FeedInfos(c.feedsFn(), func(i feeds.FeedInfo) bool { return i.PublicationDebt })
		}
		if c.geoipViewFn != nil {
			live.GeoIP = policymatch.NewGeoIPSnapshotFromView(c.geoipViewFn)
		} else {
			live.GeoIP = policymatch.NewGeoIPSnapshotFromLive(c.geoipStatusFn, c.geoipLookupFn)
		}
	}
	return live
}

// SetLLDPNeighborsFn sets a callback for retrieving live LLDP neighbor snapshots.
func (c *CLI) SetLLDPNeighborsFn(fn func() lldp.NeighborSnapshot) {
	c.lldpNeighborsFn = fn
}

// SetDDNSStatsFn sets a callback for retrieving live DHCP dynamic-DNS
// counters (#1387 inc-2). Nil leaves the show config-only.
func (c *CLI) SetDDNSStatsFn(fn func() *dhcpserver.DDNSStats) {
	c.ddnsStatsFn = fn
}

// SetPCPCallbacks wires live RFC 6887 PCP server accessors for
// `show security nat pcp` and `clear security nat pcp` (#19582).
func (c *CLI) SetPCPCallbacks(
	statsFn func() *pcp.Stats,
	leasesFn func() []pcp.LeaseInfo,
	clearFn func(inside netip.Addr) int,
) {
	c.pcpStatsFn = statsFn
	c.pcpLeasesFn = leasesFn
	c.pcpClearFn = clearFn
}

// SetFlowCollectorHealthFn sets a callback for retrieving live
// per-collector NetFlow v9 / IPFIX write-health (#2464). Nil leaves
// `show flow-monitoring statistics` reporting "no flow export configured".
func (c *CLI) SetFlowCollectorHealthFn(fn func() []flowexport.ExporterCollectorHealth) {
	c.flowCollectorHealthFn = fn
}

// SetFlowExportTestFn sets the callback for `request services flow-monitoring test-export` (#19588).
func (c *CLI) SetFlowExportTestFn(fn func() ([]flowexport.TestExportResult, error)) {
	c.flowExportTestFn = fn
}

// SetRatesFn sets the callback for `show interfaces rates [1s|1m]` (#19588).
func (c *CLI) SetRatesFn(fn func(window time.Duration, iface string) RatesSnapshot) {
	c.ratesFn = fn
}

// SetListenersFn wires the effective management-listener snapshot source for
// `show system services` (#6385). The daemon passes Daemon.effectiveListeners —
// the SAME snapshot the remote gRPC renderer reads — so the local console and
// the remote `cli` report identical, post-bind listener addresses. Nil leaves
// showSystemServices on the documented loopback defaults (offline / unit test).
func (c *CLI) SetListenersFn(fn func() sysservices.Listeners) {
	c.listenersFn = fn
}

// SetBootstrapImportFn wires the recorded day-0 / bootstrap config-import
// outcome for `show system bootstrap-import` (#6496). The daemon passes
// Daemon.BootstrapImportSnapshot — the SAME snapshot /health and the gRPC
// ShowText renderer read — so the console, the remote `cli`, and the health
// probe cannot disagree about whether the day-0 configuration applied. Nil
// leaves the command reporting an unrecorded outcome (offline / unit test).
func (c *CLI) SetBootstrapImportFn(fn func() bootstrapshow.Snapshot) {
	c.bootstrapImportFn = fn
}

// SetKernelUpgradeStatusFn wires the #1930 kernel-channel state for
// `show system kernel-upgrade` (#6495). Before this, the only readout of an
// in-flight kernel roll was a root shell running `xpfd upgrade kernel status`
// or journald — automation had a path (the xpf-deploy orchestrator polls that
// verb over node_exec) and the human operator did not.
func (c *CLI) SetKernelUpgradeStatusFn(fn func() upgrade.ChannelStatus) {
	c.kernelUpgradeStatusFn = fn
}

// SetHostInboundAppliedFn wires the #7181/#17323 applied-state snapshot for
// `show security zones [detail]` on the console so it renders the same
// applied-vs-desired verdict as REST and gRPC. Nil leaves the command
// rendering desired-only (absence claims nothing).
func (c *CLI) SetHostInboundAppliedFn(fn func() hostinbound.Applied) {
	c.hostInboundAppliedFn = fn
}

// SetDDNSOwnedRecordsFn sets a callback for retrieving the DHCP
// dynamic-DNS records this node currently owns (#1387 inc-2).
func (c *CLI) SetDDNSOwnedRecordsFn(fn func() []dhcpserver.DDNSOwnedRecordView) {
	c.ddnsOwnedRecordsFn = fn
}

// SetSurfaceADDNSStatsFn sets a callback for retrieving live Surface A
// (router/interface-address) DDNS counters (#2691 P2). Nil leaves the show
// config-only.
func (c *CLI) SetSurfaceADDNSStatsFn(fn func() *ddnspkg.SurfaceAStats) {
	c.surfaceADDNSStatsFn = fn
}

// SetSurfaceADDNSStatusFn sets a callback for retrieving the Surface A DDNS
// per-scope last-published views for `show services dynamic-dns detail` (#2691
// P2).
func (c *CLI) SetSurfaceADDNSStatusFn(fn func() []ddnspkg.SurfaceAStatusView) {
	c.surfaceADDNSStatusFn = fn
}

// SetSurfaceADDNSForceFn sets the operator force-now / check-now callback for
// `request system dynamic-dns update|check` (#3276).
func (c *CLI) SetSurfaceADDNSForceFn(fn func(force bool) (bool, string)) {
	c.surfaceADDNSForceFn = fn
}

// SetVersion sets the software version string for show version.
func (c *CLI) SetVersion(v string) {
	c.version = v
}

// configOwnedNow reports whether this CLI session owns configuration mode.
func (c *CLI) configOwnedNow() bool {
	c.configOwnedMu.Lock()
	defer c.configOwnedMu.Unlock()
	return c.configOwned
}

// setConfigOwned records this CLI session's configuration ownership.
func (c *CLI) setConfigOwned(owned bool) {
	c.configOwnedMu.Lock()
	defer c.configOwnedMu.Unlock()
	c.configOwned = owned
}

// UserClass returns the current RBAC login class. It is the only
// sanctioned read of userClass (#16071): the daemon may re-resolve
// the class on config apply while the console dispatches commands.
func (c *CLI) UserClass() string {
	c.userClassMu.RLock()
	defer c.userClassMu.RUnlock()
	return c.userClass
}

// SetUserClass sets the login class for RBAC permission checks.
func (c *CLI) SetUserClass(class string) {
	c.userClassMu.Lock()
	defer c.userClassMu.Unlock()
	c.userClass = class
}

// SetRefreshUserClassFn wires the daemon's re-resolution callback
// (#16071). Called at dispatch entry so a committed change to the
// console user's `system login` assignment takes effect on the next
// command without a daemon restart.
func (c *CLI) SetRefreshUserClassFn(fn func()) {
	c.refreshUserClassFn = fn
}

// refreshUserClass re-resolves the login class from the active
// config when the daemon wired a refresher; otherwise a no-op.
func (c *CLI) refreshUserClass() {
	if c.refreshUserClassFn != nil {
		c.refreshUserClassFn()
	}
}

// SetVRRPManager sets the VRRP manager for runtime state queries.
func (c *CLI) SetVRRPManager(m *vrrp.Manager) {
	c.vrrpMgr = m
}

// SetRAManager sets the embedded IPv6 Router Advertisement sender manager for
// live `show ipv6 router-advertisement` status (#17323).
func (c *CLI) SetRAManager(m *ra.Manager) {
	c.raMgr = m
}

// SetApplyConfigFn wires the daemon's full reconcile callback into the
// CLI so commits issued through the in-process CLI go through the same
// path gRPC/HTTP use. Required for D3 RSS indirection reapply on
// `set system dataplane workers N` and `rss-indirection enable|disable`
// (#797 H2). When nil, CLI commits fall back to the legacy
// applyToDataplane() path.
func (c *CLI) SetApplyConfigFn(fn func(*config.Config)) {
	c.applyConfigFn = fn
}

// SetCommitFns wires the daemon's atomic commit+apply callbacks
// (#846). When set, handleCommit routes through these instead of
// calling store.Commit directly so the commit→apply pair is atomic
// against HTTP/gRPC/event-engine commits.
func (c *CLI) SetCommitFns(
	commitFn func(ctx context.Context, comment string) (*config.Config, error),
	commitConfirmedFn func(ctx context.Context, minutes int) (*config.Config, error),
) {
	c.commitFn = commitFn
	c.commitConfirmedFn = commitConfirmedFn
}

// SetFactoryResetFn wires the daemon's coordinated factory-reset transaction
// (#5871) so the in-process `request system zeroize` runs its wipe under the
// daemon apply gate + terminal reset generation, IDENTICAL to the gRPC zeroize
// path (grpcapi.Config.ZeroizeFn -> daemon.factoryReset — the same function).
// Without it a console zeroize erased state out-of-band, so a concurrent commit
// / HA-sync / reconcile could re-create the just-wiped .configdb SSOT or
// re-render the erased secrets. Leave unset for a CLI spawned outside the daemon
// (offline recovery / unit test): performConsoleZeroize then falls back to an
// ungated direct wipe (no reconcile loop is running to race).
func (c *CLI) SetFactoryResetFn(fn func(ctx context.Context, wipe func() error) error) {
	c.factoryResetFn = fn
}

// SetFabricPeer configures fabric peer dialing for cluster-wide queries.
// VRF membership is resolved for each dial so a live management-VRF rebind
// cannot leave the CLI on the transport device captured at startup.
func (c *CLI) SetFabricPeer(addrFn func() []string, vrfDeviceFn func() string) {
	c.fabricPeerAddrFn = addrFn
	c.fabricVRFDeviceFn = vrfDeviceFn
}

// nextLine returns the next console input line. It prefers the readLineFn
// test seam (via c.readLine) when one is installed and otherwise reads from
// the live readline instance, so Run's loop is drivable in tests without a
// TTY while production behaviour is unchanged.
func (c *CLI) nextLine() (string, error) {
	if c.readLineFn != nil {
		return c.readLine()
	}
	return c.rl.Readline()
}

// runOneLine executes one iteration of Run's read/dispatch loop and reports
// whether the console should exit (done). It is the exact per-iteration body
// Run executes — including the io.EOF arm — extracted so tests can drive it
// through the readLineFn seam (Run itself constructs its own readline on
// os.Stdin and cannot be entered in a test).
func (c *CLI) runOneLine() (done bool, err error) {
	if c.store.IsConfirmPending() {
		fmt.Println("[commit confirmed pending - issue 'commit' to confirm]")
		if alarm := c.store.ConfirmAlarm(); alarm != "" {
			fmt.Println("[ALARM: " + alarm + "]")
		}
	}
	line, err := c.nextLine()
	if err != nil {
		if err == readline.ErrInterrupt {
			return false, nil
		}
		if err == io.EOF {
			// Ctrl-D: exit own config mode, or exit CLI if
			// already in operational mode (or config mode is
			// a foreign holder's — #16793).
			if c.handleConsoleEOF() {
				return false, nil
			}
			return true, nil
		}
		return false, err
	}

	var editPath []string
	if c.store != nil {
		editPath = c.store.GetEditPath()
	}
	if recErr := cliterm.RecordHistoryLineAt(editPath, c.historyFile, line); recErr != nil {
		fmt.Fprintf(os.Stderr, "warning: record history: %v\n", recErr)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return false, nil
	}

	if err := c.dispatch(line); err != nil {
		if err == errExit {
			return true, nil
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
	}
	// Refresh prompt after every command so cluster role
	// changes (failover) are reflected immediately.
	c.refreshPrompt()
	return false, nil
}

// ExecForTest dispatches a single CLI command line without opening readline,
// for cross-package tests (e.g. pkg/daemon) verifying end-to-end console
// rendering alongside gRPC and REST (#17323).
func (c *CLI) ExecForTest(line string) error {
	return c.dispatch(line)
}

// Run starts the interactive CLI loop.
func (c *CLI) Run() error {
	var err error
	completer := &cliCompleter{cli: c}
	historyFile := filepath.Join(os.Getenv("HOME"), ".xpf_history")
	if err := cliterm.SecureReadlineHistory(historyFile); err != nil {
		return fmt.Errorf("secure readline history: %w", err)
	}

	historySeed, err := cliterm.ReadHistorySeed(historyFile)
	if err != nil {
		return fmt.Errorf("read readline history: %w", err)
	}
	c.historyFile = historyFile
	c.rl, err = readline.NewEx(cliterm.ConfigureReadlineHistory(&readline.Config{
		Prompt:          c.operationalPrompt(),
		HistoryLimit:    10000,
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
		AutoComplete:    completer,
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		Listener: readline.FuncListener(func(line []rune, pos int, key rune) ([]rune, int, bool) {
			if key != '?' || pos < 1 {
				return line, pos, false
			}
			// Strip the '?' that readline already inserted.
			cleanLine := make([]rune, 0, len(line)-1)
			cleanLine = append(cleanLine, line[:pos-1]...)
			cleanLine = append(cleanLine, line[pos:]...)
			// Parse words from text before cursor.
			text := string(cleanLine[:pos-1])

			// Pipe filter help: "show ... | ?"
			if pipeCandidates, handled := completePipeFilter(text + " "); handled {
				if len(pipeCandidates) > 0 {
					writeCompletionHelp(c.rl.Stdout(), pipeCandidates)
				}
				// Suppress duplicate help if readline calls Do() for this key.
				completer.helpWritten = true
				return cleanLine, pos - 1, true
			}

			words := strings.Fields(text)
			trailingSpace := len(text) > 0 && text[len(text)-1] == ' '
			var partial string
			if !trailingSpace && len(words) > 0 {
				partial = words[len(words)-1]
				words = words[:len(words)-1]
			}
			var candidates []completionCandidate
			// #14988: `?` help goes through the same gated computation
			// as TAB (completeForHelp) — never the ungated schema/tree.
			candidates = c.completeForHelp(words, partial)
			if len(candidates) > 0 {
				writeCompletionHelp(c.rl.Stdout(), candidates)
			}
			// Suppress duplicate help if readline calls Do() for this key.
			completer.helpWritten = true
			return cleanLine, pos - 1, true
		}),
	}))
	if err != nil {
		return fmt.Errorf("readline init: %w", err)
	}
	defer c.rl.Close()
	if err := cliterm.SeedHistory(c.rl, historySeed); err != nil {
		return err
	}

	// Commit-confirmed timeout rollback ownership (#1922 Item 1a).
	//
	// In daemon mode the in-process CLI routes commit-confirmed through
	// commitConfirmedFn (= d.commitConfirmedAndApply), so the timer is
	// armed inside the daemon's store and xpfd's own rollback executor
	// (d.executeConfirmedRollback, registered via store.SetRollbackExecutor
	// at daemon init) owns the timeout rollback — acquiring the apply
	// semaphore then running store promotion + full reconcile atomically,
	// in ALL modes (gRPC/REST/remote-cli as well as this shell). The old
	// interactive-only, non-atomic SetCentralRollbackHandler path is gone.
	//
	// Standalone mode (commitConfirmedFn nil, e.g. a CLI embedded without
	// a daemon): runCommitConfirmed arms c.store's own timer and there is
	// no daemon executor. Register a minimal store executor here so the
	// timeout still re-applies the rolled-back config to the dataplane —
	// preserving the prior standalone behavior — instead of falling back
	// to the store's store-only performAutoRollback.
	if c.commitConfirmedFn == nil {
		c.store.SetRollbackExecutor(func(gen uint64) {
			prevCfg, ok := c.store.PromoteRollback(gen)
			if !ok || prevCfg == nil {
				return
			}
			if c.applyConfigFn != nil {
				c.applyConfigFn(prevCfg)
			} else if c.dp != nil {
				if err := c.applyToDataplane(prevCfg); err != nil {
					fmt.Fprintf(os.Stderr, "\nwarning: auto-rollback dataplane apply failed: %v\n", err)
				}
			}
			c.reloadSyslog(prevCfg)
			fmt.Fprintf(os.Stderr, "\ncommit confirmed timed out, configuration has been rolled back\n")
		})
	}

	fmt.Println("xpf stateful firewall - Junos-style CLI")
	fmt.Println("Type '?' for help")
	fmt.Println()

	// Catch SIGINT to prevent process termination.
	// readline handles ^C during input (returns ErrInterrupt).
	// During dispatch, this absorbs the signal so it doesn't kill the daemon.
	// Double Ctrl-C within 2s exits the CLI.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)

	exitCh := make(chan struct{})
	runDone := make(chan struct{})
	defer func() {
		signal.Stop(sigCh)
		close(runDone)
	}()
	go c.handleConsoleInterrupts(sigCh, exitCh, runDone)

	for {
		select {
		case <-exitCh:
			return nil
		default:
		}
		done, err := c.runOneLine()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
	// The read loop above never falls through — every exit is a `return`
	// (exitCh, io.EOF at operational level, Readline error, or errExit from
	// dispatch). A trailing `return nil` here was unreachable and tripped
	// `go vet` (codex-182 A10-b00-C02); Go accepts the infinite `for {}` as
	// the function's terminating statement, so no return is needed.
}

// handleConsoleInterrupts is Run's SIGINT arm. Keeping the signal loop in a
// method lets tests inject a signal channel without sending process-wide
// signals; Run calls this exact method for its double-Ctrl-C path.
func (c *CLI) handleConsoleInterrupts(sigCh <-chan os.Signal, exitCh chan struct{}, runDone <-chan struct{}) {
	var lastInterrupt time.Time
	for {
		select {
		case <-runDone:
			return
		case _, ok := <-sigCh:
			if !ok {
				return
			}
			// If a commit or an external command is running, cancel
			// it. commitCancel takes priority because a commit
			// hanging on the apply semaphore is the only path that
			// actually needs ctx-aware cancellation; external
			// commands fall back if no commit is in flight.
			c.cmdMu.Lock()
			commitCancel := c.commitCancel
			cmdCancel := c.cmdCancel
			c.cmdMu.Unlock()
			if commitCancel != nil {
				commitCancel()
				continue
			}
			if cmdCancel != nil {
				cmdCancel()
				continue
			}
			now := time.Now()
			if now.Sub(lastInterrupt) < 2*time.Second {
				c.releaseLocalConfigureOnInterrupt()
				close(exitCh)
				return
			}
			lastInterrupt = now
		}
	}
}

// handleConsoleEOF handles Ctrl-D (io.EOF from readline) for
// the in-process console (#16793): it exits configuration mode only
// when THIS session acquired the lock itself and then only via the
// session-scoped release, so a foreign holder's candidate and lock survive.
// It reports whether it stayed in the loop (true) or the console should
// exit (false).
func (c *CLI) handleConsoleEOF() bool {
	if c.configOwnedNow() {
		if c.store.ExitConfigureSession(localConfigSessionID) {
			c.setConfigOwned(false)
			if c.rl != nil {
				c.rl.SetPrompt(c.operationalPrompt())
			}
			fmt.Println("\nExiting configuration mode")
			return true
		}
		// Stale flag: this session no longer holds the lock (reclaimed
		// or force-cleared). Clear it and fall through to exit.
		c.setConfigOwned(false)
	}
	return false
}

// releaseLocalConfigureOnInterrupt releases this session's own
// configuration lock on the double Ctrl-C exit path (#16793). A
// foreign holder's candidate and lock MUST survive; the console is
// ending anyway, which is the strictly stronger action.
func (c *CLI) releaseLocalConfigureOnInterrupt() {
	if c.configOwnedNow() {
		c.store.ExitConfigureSession(localConfigSessionID)
		c.setConfigOwned(false)
	}
}

func (c *CLI) refreshPrompt() {
	if h, err := os.Hostname(); err == nil && h != "" {
		c.hostname = h
	}
	if c.rl != nil {
		c.rl.SetPrompt(c.promptForCurrentMode())
	}
}

func (c *CLI) promptForCurrentMode() string {
	if c.store != nil && c.store.InConfigModeForSession(localConfigSessionID) {
		return c.configPrompt()
	}
	return c.operationalPrompt()
}

func (c *CLI) clusterPrefix() string {
	if c.cluster == nil {
		return ""
	}
	// #19169: the prompt needs only RG0's state; GroupState would run the
	// transfer-readiness callback on every prompt.
	rg0, known := c.cluster.LocalGroupState(0)
	if !known {
		return ""
	}
	role := "secondary"
	if rg0 == cluster.StatePrimary {
		role = "primary"
	}
	return fmt.Sprintf("{%s:node%d}", role, c.cluster.NodeID())
}

func (c *CLI) operationalPrompt() string {
	return fmt.Sprintf("%s%s@%s> ", c.clusterPrefix(), c.username, c.hostname)
}

func (c *CLI) configPrompt() string {
	return fmt.Sprintf("%s%s@%s# ", c.clusterPrefix(), c.username, c.hostname)
}
