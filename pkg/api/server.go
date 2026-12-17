package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ddns"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/dhcpserver"
	"github.com/psaab/xpf/pkg/eventengine"
	"github.com/psaab/xpf/pkg/feeds"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/fsatomic"
	"github.com/psaab/xpf/pkg/fwdstatus"
	"github.com/psaab/xpf/pkg/geoip"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/hostinbound"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/ipsec"
	"github.com/psaab/xpf/pkg/lb"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/nicstats"
	"github.com/psaab/xpf/pkg/pcp"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/tailscale"
	"github.com/psaab/xpf/pkg/vrrp"

	"github.com/psaab/xpf/pkg/sysservices"
)

// ClusterSessionService is the HA-aware session surface the REST session
// handlers delegate to so REST and gRPC share ONE cross-node session path
// (#3423). The daemon wires the live *grpcapi.Server, which clears/queries
// the LOCAL node AND fans out to the cluster peer over the fabric gRPC
// link (clearPeerSessions / fetchPeerSessions). All three methods already
// exist on the gRPC server; REST builds the protobuf request and maps the
// response back to its JSON types. A nil service (standalone build, or a
// unit test that does not wire it) makes the REST handlers fall back to
// LOCAL-ONLY behavior — the pre-#3423 contract.
type ClusterSessionService interface {
	// ClearSessions clears all sessions on the local node and, in a
	// cluster, forwards the clear to the peer, returning per-family counts
	// plus a partial-failure summary (peer unreachable / peer clear failed).
	ClearSessions(context.Context, *pb.ClearSessionsRequest) (*pb.ClearSessionsResponse, error)
	// GetSessions returns the HA-aware session list; with IncludePeer set it
	// stamps the peer node's sessions onto the response's Peer field.
	GetSessions(context.Context, *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error)
	// GetSessionSummary returns the HA-aware summary; with IncludePeer set it
	// stamps the peer node's summary onto the response's Peer field.
	GetSessionSummary(context.Context, *pb.GetSessionSummaryRequest) (*pb.GetSessionSummaryResponse, error)
	// GetZonePairSummary returns the HA-aware zone-pair breakdown; with
	// IncludePeer set it stamps the peer node's breakdown onto the response's
	// Peer field (#3592).
	GetZonePairSummary(context.Context, *pb.GetZonePairSummaryRequest) (*pb.GetZonePairSummaryResponse, error)

	// PeerSessions / PeerSessionSummary / PeerZonePairSummary return ONLY the
	// cluster peer's view, with NO local table walk (#5968).
	//
	// The three handlers above already walked the local table themselves before
	// delegating for include_peer, and then discarded the delegate's local
	// result — keeping only its Peer field. That was a second full-table
	// traversal per request, contending with the live session-sync path for the
	// same per-bucket map locks. #5880 fixed the double-ACQUIRE on this path;
	// this is the double-WALK, which survived it.
	//
	// These are in-process only, so they cost no protobuf or wire change, and
	// they acquire through the SAME lease-aware limiter the full methods use —
	// slot accounting is identical before and after, so the #5880 lease
	// guarantee is preserved rather than quietly retired.
	PeerSessions(context.Context, *pb.GetSessionsRequest) (*pb.GetSessionsResponse, error)
	PeerSessionSummary(context.Context) (*pb.GetSessionSummaryResponse, error)
	PeerZonePairSummary(context.Context) (*pb.GetZonePairSummaryResponse, error)
}

// CompileHealthSnapshot mirrors daemon.CompileHealth without the import.
// Keeping pkg/api -> pkg/daemon free of a back-edge preserves the layered
// build shape; the daemon injects a callback that returns this struct.
// IpsecCaptureWitness is the authenticated S5 capture/reinject witness.
// Available distinguishes a real actor snapshot from an unwired daemon; zero
// counters in an available snapshot are authoritative zeros, while an
// unavailable snapshot is omitted from /metrics. run_id, generation, and
// permit_epoch are the join key shared with the Rust s5_reinject status block.
type IpsecCaptureWitness struct {
	Available       bool
	RunID           string
	ActorActive     bool
	PermitState     string
	PermitEpoch     uint64
	Generation      uint64
	Consumed        uint64
	Adjudicated     uint64
	Reinjected      uint64
	Written         uint64
	Uncertain       uint64
	LateCompletions uint64
	Timeouts        uint64
	Stale           uint64
	Cancelled       uint64
	Refused         uint64
	// D11 identity is separate so cumulative process counters never get
	// relabeled as an attestation-run counter.
	D11Available       bool
	D11RunID           string
	D11Generation      uint64
	D11PermitEpoch     uint64
	D11Suppressed      uint64
	D11Deny52          uint64
	DeliveredAvailable bool
	Delivered          uint64
}
type CompileHealthSnapshot struct {
	EverSucceeded    bool
	FailureCount     uint64
	LastError        string
	LastErrorUnixSec int64
}

// BootstrapImportSnapshot mirrors daemon.BootstrapImport without the import,
// so pkg/api -> pkg/daemon stays a one-way edge (#4184). The daemon injects a
// callback returning this; /health surfaces the day-0 config-import outcome so
// a failed bootstrap import is visible beyond a single journald WARN.
type BootstrapImportSnapshot struct {
	Status  string // "ok" | "loaded-from-db" | "rescue-fallback" | "no-config" | "credential-apply-pending" | "credential-apply-failed" | "import-failed" | "db-compile-failed" | "db-absent-with-history" | ""
	Error   string // detail when Status reports a boot load or apply failure
	UnixSec int64
	Failed  bool // true for a fail-closed DB load, import, or initial credential-apply failure
}

// BinaryUpgradeStatusSnapshot mirrors the durable postinst result without
// exposing parse errors or shell/journal details on the unauthenticated health
// endpoint. Readable distinguishes an absent record from an unreadable one.
type BinaryUpgradeStatusSnapshot struct {
	Readable       bool
	Pending        bool
	StagedVersion  string
	RunningVersion string
	Reason         string
	RecordedAtUnix int64
}

// Config configures the API server.
type Config struct {
	Addr string
	// Addrs is the full set of HTTP listen addresses (#14583): one per address
	// family when the web-management interface is dual-stack. Addr mirrors
	// Addrs[0] (and is the sole address when len(Addrs) <= 1) so single-address
	// callers keep working; the listener lifecycle binds EVERY entry.
	Addrs     []string
	HTTPSAddr string // HTTPS listen address (empty = no HTTPS)
	// HTTPSAddrs is the HTTPS counterpart of Addrs (#14583).
	HTTPSAddrs []string
	// BindDevices maps a full listen address ("host:port", IPv6 host
	// bracketed, exactly as it appears in Addrs/HTTPSAddrs) to the kernel
	// device the listener socket must be scoped to via SO_BINDTODEVICE
	// (#16709). Keys absent from the map (or mapping to "") bind unscoped,
	// the pre-#16709 net.Listen behaviour. The daemon populates this for
	// web-management legs whose configured interface is enslaved to a VRF
	// (fxp0 -> vrf-mgmt, or a tenant virtual-router member -> vrf-<name>):
	// an unscoped bind to a VRF-slave address is refused EADDRNOTAVAIL
	// because the address lives only in the VRF's local table, so the
	// usual Junos `web-management ... interface fxp0.0` idiom could never
	// serve. Scoping to the VRF master (not the slave interface) keeps
	// every address of that VRF reachable on the leg, mirroring the
	// grpcapi fabric listener. Production only; nil is the default.
	BindDevices map[string]string
	// BindDeviceIfIndexFn resolves a SO_BINDTODEVICE VRF device name to its
	// current live kernel ifindex (#19561). Return (idx, true, nil) when the
	// VRF exists, (0, false, nil) when it is confirmed absent, and
	// (0, false, err) on a transient lookup error or foreign non-VRF occupant.
	// nil defaults to net.InterfaceByName.
	BindDeviceIfIndexFn func(device string) (ifindex int, found bool, err error)
	// HTTPBindDegraded / HTTPSBindDegraded mark that Addr/Addrs (resp.
	// HTTPSAddr/HTTPSAddrs) is the loopback fallback because the configured
	// interface had no usable kernel address at resolution time (#14582), not
	// the interface address itself. The daemon's management reconciler uses
	// this to avoid recording the leg as converged on the configured
	// interface and to report it non-Listening until a later re-resolution
	// lands on the interface address.
	HTTPBindDegraded  bool
	HTTPSBindDegraded bool
	TLS               bool   // enable HTTPS with a management certificate
	TLSCertificate    string // optional PEM certificate-chain path
	TLSPrivateKey     string // optional PEM private-key path; pair must be configured together
	// TLSSelfSignedDir is the directory the durable self-signed management
	// pair (cert.pem/key.pem) is loaded from or minted into when no custom
	// pair is configured (#17213). Empty defaults to the production
	// /etc/xpf/tls. The daemon leaves it empty; tests set it to a writable
	// temp dir at CONSTRUCTION so NewServer's own leg build exercises the
	// production install path (buildHTTPSServer) — replacing the former
	// post-construction hook that re-implemented per-leg certificate
	// installation in parallel with production (#17213).
	TLSSelfSignedDir string
	Auth             *AuthConfig // nil = no authentication; MetricsRequireAuth inside it opts loopback /metrics into credential gating (#16072)
	// MetricsRequireAuth opts loopback /metrics into api-auth credential
	// gating (#16072). The daemon copies it from
	// `web-management api-auth metrics-require-auth`; the management
	// reconciler also stamps it into Auth.MetricsRequireAuth on every
	// reconcile, so a gate-only commit publishes through the same live
	// swap as a credential change. No effect without Auth (nil snapshot
	// passes through) and no effect on a non-loopback bind (#4162).
	MetricsRequireAuth bool
	// AllowedHosts lists optional additional hostnames or IP literals (without
	// port) accepted in the HTTP Host header by the #19276 DNS-rebinding guard
	// beyond the per-listener defaults (loopback hosts, concrete IP literals on
	// non-loopback listeners, bind host, configured system host-name/FQDN, and
	// served TLS leaf SANs). Empty in the default posture.
	AllowedHosts []string
	// ListenFunc is the listener factory the server binds through (#5866).
	// nil defaults to net.Listen; a test injects a fake so the
	// make-before-break listener reconcile is exercised without real ports.
	ListenFunc func(network, address string) (net.Listener, error)
	// PeerLookupFn resolves the identity of the peer end of an accepted
	// connection, for the #5561 server-side authorization gate. `client` is
	// the connection's remote address and `server` its local address. nil
	// defaults to authz.LookupPeer, the kernel socket-table lookup.
	//
	// It is a seam, not a mock: a test injects a chosen identity so the route
	// table and the class evaluation are exercised for a principal the test
	// picks, instead of only for whichever account happens to run the suite.
	// The kernel lookup itself is covered against real sockets in pkg/authz,
	// and the REST gate is covered end-to-end with no injection at all by
	// TestProductionServerEnforcesRealPeerIdentity_5561.
	PeerLookupFn func(client, server net.Addr) authz.PeerIdentity
	// PeerLocalityFn re-derives, at the moment an api-auth credential is about
	// to speak for a caller, whether that caller is on THIS host (#5561). nil
	// defaults to authz.PeerCouldBeLocalNow, a fresh interface enumeration.
	//
	// It is a second seam rather than a re-use of PeerLookupFn because the two
	// answer different questions at different moments: PeerLookupFn is the
	// accept-time identity, this is the authoritative locality re-check the
	// credential row performs. A test that fabricates an off-box peer over a
	// real LOOPBACK listener must state that premise here too — the production
	// re-check would otherwise, correctly, call 127.0.0.1 one of ours and deny.
	PeerLocalityFn func(client, server net.Addr) bool
	// NICStatsFn reads hardware NIC drop statistics for a kernel device name
	// (#19588). nil defaults to nicstats.Read (Linux ETHTOOL_GSTATS ioctl).
	NICStatsFn   func(ifname string) nicstats.HWDrops
	Store        *configstore.Store
	DP           apiRuntimeDataPlane
	FwdSampler   *fwdstatus.Sampler
	EventBuf     *logging.EventBuffer
	Routing      *routing.Manager
	EphemeralRIB *routing.EphemeralRIB
	FRR          *frr.Manager
	IPsec        *ipsec.Manager
	DHCP         *dhcp.Manager
	VRRPMgr      *vrrp.Manager // native VRRP manager
	// #846: atomic commit+apply callbacks. The daemon holds its
	// apply semaphore across configstore.Commit and applyConfig, so
	// two concurrent committers can't interleave their commit→apply
	// pairs. Returns ctx.Err() if the request is canceled before the
	// semaphore is acquired (handlers translate to 408/503).
	CommitFn                 func(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error)
	CommitReceiptFn          func(ctx context.Context, authority configstore.CommitAuthority, comment string) (configstore.CommitReceipt, error)
	CommitConfirmedFn        func(ctx context.Context, authority configstore.CommitAuthority, minutes int) (*config.Config, error)
	CommitConfirmedReceiptFn func(ctx context.Context, authority configstore.CommitAuthority, minutes int) (configstore.CommitReceipt, error)
	// CompileHealthFn surfaces dataplane compile state via /health (#758).
	// Returning a snapshot with EverSucceeded=false and FailureCount>0
	// makes /health return 503 so operators see the degraded state
	// instead of reading "status: ok" alongside a one-shot WARN in the
	// journal. Optional; if nil, /health keeps the pre-#758 behaviour.
	CompileHealthFn func() CompileHealthSnapshot
	// BootstrapImportFn surfaces the day-0 / bootstrap config-import outcome
	// via /health (#4184, mirrors CompileHealthFn). It is reported as a
	// non-fatal field (like rollback_history_degraded): a failed import means
	// the box is in the lifeline-safe bootstrap state, so surfacing the cause
	// is the goal — not pulling a still-reachable box from a probe-gated
	// rotation. Optional; if nil, the field is omitted.
	BootstrapImportFn func() BootstrapImportSnapshot

	// BinaryUpgradeStatusFn reports a durable postinst publish/cut failure and
	// the daemon's actual running version. It is informational: the old
	// generation remains available, so this does not pull a forwarding node
	// from readiness rotation. Optional; if nil, fields are omitted.
	BinaryUpgradeStatusFn func() BinaryUpgradeStatusSnapshot

	// HostInboundAppliedFn returns the #7181/#17323 APPLIED state of the
	// host-inbound nftables surface. nil renders desired-only, exactly as
	// before #7181 -- an unwired callback must never be reported as healthy.
	HostInboundAppliedFn func() hostinbound.Applied
	// ConfigPersistDegradedFn surfaces the configstore's persist-degraded
	// state via /health and the xpf_daemon_config_persist_degraded gauge
	// (#1799, mirrors the CompileHealthFn pattern). Returning true means
	// config persistence is degraded, which now covers three causes: the
	// RUNNING active config failed to persist to disk (HA SyncApply or
	// commit-confirmed auto-rollback hit a write error) and the background
	// retry has not yet succeeded — a daemon restart would load a stale
	// config (#1799); a RESOLVED commit-confirmed record's removal is not
	// yet durable, so a restart could resurrect its rollback (#5835); or
	// boot recovery could not READ confirm.json, so the pending rollback
	// window is already lost and an UNCONFIRMED config is standing with no
	// timer (#8566). The last one is not self-healing — the window cannot
	// be recovered — and clears only when a later arm or removal of a
	// confirm record succeeds. /health returns 503 while degraded.
	// Optional; if nil, the check and gauge are omitted.
	ConfigPersistDegradedFn func() bool
	// EarlyInputGuardSwapFailedFn surfaces a failed bootstrap lifeline-guard
	// swap via /health (non-fatal field) and the
	// xpf_early_input_guard_swap_failed gauge (#10751, mirrors the
	// RollbackHistoryDegradedFn pattern). Returning true means bootstrap
	// retained the global input barrier; remote recovery may be blocked.
	// Optional; if nil, the field and gauge are omitted.
	EarlyInputGuardSwapFailedFn func() bool
	// VRRPLocalPrioritiesFn returns this node's per-redundancy-group VRRP
	// priorities (cluster.Manager.LocalPriorities), so the /vrrp handler can
	// build the RETH instances the same way every other surface does (#8321
	// finding 15). Without it the REST endpoint reported only the generic
	// per-interface `vrrp-group` instances and returned an EMPTY set on a
	// chassis cluster, where the VIPs live on RETH instances — a parity gap
	// with the gRPC GetVRRPStatus, which has appended CollectRethInstances
	// all along. Optional; if nil, only the generic instances are reported,
	// which is the pre-#8321 behaviour and the right answer for a
	// non-clustered node.
	VRRPLocalPrioritiesFn func() map[int]int
	// RollbackHistoryDegradedFn surfaces the configstore's
	// rollback-history-degraded state via /health and the
	// xpf_config_rollback_persist_degraded gauge (#3441, mirrors the
	// ConfigPersistDegradedFn pattern). Returning true means the most
	// recent commit failed to durably write its text rollback-history
	// files. UNLIKE ConfigPersistDegradedFn this does NOT make /health
	// return 503: the commit succeeded and the active config is durable
	// (the rollback files are a best-effort recovery aid), so it is
	// reported as a non-fatal field plus the gauge for alerting. Optional;
	// if nil, the field and gauge are omitted.
	RollbackHistoryDegradedFn func() bool
	// ArchiveHealthFn returns an atomic snapshot of local auto-archive health
	// (current degradation bit, cumulative failure count, and admission skip
	// count) sampled under one Store read lock (#11805, #19955). Optional;
	// non-fatal health fields and archive metrics are omitted when nil.
	ArchiveHealthFn func() configstore.ArchiveHealth
	// JournalPermsDegradedFn surfaces the configstore journal's
	// permission-repair-degraded state via /health and the
	// xpf_config_journal_perms_degraded gauge (#9898 F-113, mirrors the
	// RollbackHistoryDegradedFn pattern). Returning true means a journal
	// segment could not be tightened to owner-only 0600 and
	// world-readable history (which may carry operator free text) may
	// still be exposed. Like RollbackHistoryDegradedFn this does NOT make
	// /health return 503: appends continue and the journal is intact (a
	// confidentiality exposure on a recovery aid, not a forwarding or
	// durability outage), so it is reported as a non-fatal field plus the
	// gauge for alerting. Optional; if nil, the field and gauge are omitted.
	JournalPermsDegradedFn func() bool
	// JournalLegacyScrubDegradedFn surfaces the configstore journal's
	// legacy-payload-scrub-degraded state via /health and the
	// xpf_config_journal_legacy_scrub_degraded gauge (#16490, mirrors the
	// JournalPermsDegradedFn pattern). Returning true means a pre-#1896
	// journal segment could not be rewritten or purged and may still
	// carry cleartext api-auth credentials. Like JournalPermsDegradedFn
	// this does NOT make /health return 503: appends continue and the
	// journal is intact (a confidentiality exposure on history, not a
	// forwarding or durability outage), so it is reported as a
	// non-fatal field plus the gauge for alerting. Optional; if nil, the
	// field and gauge are omitted.
	JournalLegacyScrubDegradedFn func() bool
	// ConfigApplyDebtFn surfaces the daemon's #9811 config-apply debt: the
	// dataplane is known to be enforcing something OTHER than the active
	// configuration, because an apply on a path with no caller to report to
	// failed and the retry owner has not yet converged. Today that path is the
	// commit-confirmed auto-rollback, where the store is promoted BEFORE the
	// apply.
	//
	// This DOES make /health return 503, and the distinction from
	// RollbackHistoryDegradedFn is the one that decides it: a degraded rollback
	// history is a recovery AID failing on a node that forwards exactly what it
	// reports, and a perfectly forwarding firewall must not be pulled from
	// rotation over one. Here the node forwards something it does NOT report —
	// the store, `show configuration`, the peer resync and the rest of this
	// payload all name a configuration the dataplane is not enforcing. That is
	// the same class as ConfigPersistDegradedFn ("a restart would load a stale
	// config"): a divergence between the reported state and the real one, which
	// an orchestrator scanning a probe must be able to act on. It is transient
	// by construction — the retry owner re-applies every 30s until it
	// converges. Optional; if nil, the check is omitted.
	ConfigApplyDebtFn func() (owed bool, failures uint64, lastErr string)
	// NeighborPhaseAgeFn surfaces the age (seconds) since each Go
	// periodic neighbor-maintenance phase last completed (#1780 Path A).
	// Keys: resolve/force_probe/clean_failed/warm. A monotonically
	// climbing age for any phase means that phase's guarded goroutine
	// is wedged (a stuck netlink/probe syscall), which is the signature
	// of the idle/overnight cold-connect hang. Optional; if nil, the
	// neighbor_periodic_last_success_age_seconds gauge is not emitted.
	NeighborPhaseAgeFn func() map[string]float64
	// IPMonStatusFn surfaces services ip-monitoring policy state for
	// the xpf_ipmon_* metrics (#1827). Optional; if nil, the family is
	// omitted.
	IPMonStatusFn func() []ipmon.PolicyStatus
	// LBMgr wires the Maglev L4 load-balancer health-agent lease manager for
	// REST (/api/v1/lb/..., /api/v1/state/lb...) and Prometheus metrics (#19580).
	LBMgr *lb.Manager
	// TailscaleStatusFn surfaces native Tailscale dataplane status for
	// `xpf_tailscale_*` Prometheus metrics and REST show-text (#19578).
	TailscaleStatusFn func() tailscale.Status
	// IPMonActuationFailuresFn surfaces the cumulative count of
	// ip-monitoring route-overlay actuations that did not converge, for
	// the xpf_ipmon_actuation_failures_total counter (#4423 L). Optional;
	// if nil the metric is omitted.
	IPMonActuationFailuresFn func() uint64
	// RouteListenerMarksFn / RouteListenerRepublishesFn surface the #7437
	// kernel-route-listener pair. Optional; nil leaves both metrics unemitted.
	RouteListenerMarksFn       func() uint64
	RouteListenerRepublishesFn func() uint64
	// SNMPTrapStatsFn supplies cumulative submissions, successful sends, and
	// drops for the xpf_snmp_traps_* counters. Optional; nil omits the family.
	SNMPTrapStatsFn func() (enqueued, sent, dropped uint64)
	// EventActionStatsFn surfaces event-options remediation action
	// counters for the xpf_event_actions_* / xpf_event_action_queue_depth
	// metrics (#2157). Optional; if nil, the family is omitted.
	EventActionStatsFn func() eventengine.Stats
	// RPMPinFailedFn surfaces the count of RPM next-hop pins currently
	// held because install/readback failed, the egress is missing or
	// unreadable, no installer is available, or the pin band is being
	// reprogrammed. Held tests do not probe the default path. A confirmed
	// admin-down egress with an installer is probed instead (#1895/#12088).
	// Backs the xpf_rpm_probe_pin_install_failures gauge. Optional; if nil,
	// the gauge is not emitted.
	RPMPinFailedFn func() float64
	// FRRReloadDegradedFn reports whether the last applied FRR reload
	// fell back to the additive vtysh -f path (full frr-reload.py diff
	// failed) and the in-manager retry has not yet converged —
	// stale-config removal is deferred while set (#1880). Backs the
	// xpf_frr_reload_degraded gauge (0/1, no labels). Optional; if nil,
	// the gauge is not emitted.
	FRRReloadDegradedFn func() bool

	// FRRQuarantinedRouteMapsFn returns the route-map names the last rendered
	// FRR managed section replaced with the #6807 bounded explicit deny. Its
	// LENGTH feeds the xpf_frr_route_maps_quarantined gauge. Optional; if nil
	// the gauge is not published.
	FRRQuarantinedRouteMapsFn func() []string

	// FRRNarrowedPolicyChainsFn returns the BGP policy-chain attachments whose
	// applied chain is narrower than authored in the last rendered FRR managed
	// section (#8363). Its LENGTH feeds xpf_frr_policy_chains_narrowed.
	// FRRNarrowedPolicyChainsDenySafeFn returns the subset whose undefined
	// members form a suffix. Optional; if nil the gauges are not published.
	// FRRNarrowedPolicyChainShapesFn returns the survivor-body shape counts
	// for the same narrowed population (#10129).
	FRRNarrowedPolicyChainsFn         func() []string
	FRRNarrowedPolicyChainsDenySafeFn func() []string
	FRRNarrowedPolicyChainShapesFn    func() map[string]int

	// NATLenientTerminalActionRulesFn returns the identities of NAT rules in
	// the ACTIVE config that the tolerant path admitted despite the strict
	// terminal-action cardinality gate (#7640). Its LENGTH feeds the
	// xpf_nat_rules_lenient_terminal_action gauge. Optional; if nil the gauge
	// is not published.
	NATLenientTerminalActionRulesFn func() []string
	// IPsecRebindPendingFn reports whether the last DHCP-lease-change IPsec
	// rebind failed and has not yet reconverged — swanctl local_addrs are
	// bound to a stale lease address while set, so the tunnel cannot
	// re-establish and the daemon's retry loop is still running (#4899).
	// Backs the xpf_ipsec_rebind_pending gauge (0/1, no labels). Optional;
	// if nil, the gauge is not emitted.
	IPsecRebindPendingFn func() bool
	// InterfaceLinkSnapshotPendingFn reports whether the last link-triggered
	// userspace snapshot refresh or its FIB-generation invalidation failed and
	// has not yet converged (#11530). Backs
	// xpf_interface_link_snapshot_refresh_pending (0/1, no labels). Optional;
	// if nil, the gauge is not emitted.
	InterfaceLinkSnapshotPendingFn func() bool
	// HostInboundConntrackRevocationOwedFn reports whether a host-inbound
	// kernel-conntrack revocation failed and has not yet been re-driven
	// (#6802). While true, an established direct-kernel connection to a
	// now-REMOVED host service may still be authorized by the host-inbound
	// chain's leading established/related accept. Backs the
	// xpf_host_inbound_conntrack_revocation_pending gauge (0/1, no labels).
	// Optional; if nil, the gauge is not emitted.
	HostInboundConntrackRevocationOwedFn func() bool
	// HostInboundConntrackFlushFailuresFn reports the monotonic count of
	// host-inbound conntrack revocation failures (#6802), retries included.
	// Backs the xpf_host_inbound_conntrack_revocation_failures_total counter.
	// Optional; if nil, the counter is not emitted.
	HostInboundConntrackFlushFailuresFn func() uint64
	// HostInboundTCPlooseDisabledFn reports whether nf_conntrack_tcp_loose
	// last verified as 0 (#10752). Backs xpf_host_inbound_tcp_loose_disabled.
	HostInboundTCPlooseDisabledFn func() bool
	// HostInboundTCPloosePostureFailuresFn reports monotonic loose-posture
	// establish/verify failures. Backs the failures_total counter.
	HostInboundTCPloosePostureFailuresFn func() uint64
	// ManagedServiceReloadOwedFn reports, per xpf-managed service, whether a
	// runtime reload is still owed because the on-disk configuration converged
	// but the reload that would load it failed (#6800). Nil on a server that
	// does not wire it, in which case the series is OMITTED rather than
	// published as an authoritative 0.
	ManagedServiceReloadOwedFn func() map[string]bool
	// ManagedServiceReloadFailuresFn reports the monotonic per-service count of
	// failed reload attempts, retries included (#6800). Same nil contract.
	ManagedServiceReloadFailuresFn func() map[string]uint64
	// RemoteArchiveStatusFn reports the number of current-config archive sites
	// still owed a copy and the cumulative failed site attempts (#11806). Nil
	// omits both metrics rather than publishing an authoritative zero.
	RemoteArchiveStatusFn func() (pendingSites, failures uint64)
	// #7615: the remaining debt-driven retry owners, on the same surface as the
	// two above. Each reports whether its loop currently owes a repair; nil on
	// a server that does not wire it, in which case the series is OMITTED
	// rather than published as an authoritative 0.
	RADeadSenderPendingFn func() bool
	// ProxyARPUnresolvedFn reports whether a configured proxy-arp interface
	// failed to resolve on the most recent reconcile (#7685). Same nil contract.
	ProxyARPUnresolvedFn     func() bool
	FabricOverlayMissingFn   func() bool
	ManagementListenerDownFn func() bool
	// ManagementListenersFn returns the effective state of BOTH management
	// listeners (#8195). It is the same sysservices.Listeners snapshot
	// `show system services` renders, so the metric and the CLI cannot
	// disagree — deliberately the same source rather than a parallel one.
	ManagementListenersFn func() sysservices.Listeners
	// SchedulerRepublishFailedFn reports whether the most recent
	// scheduler-driven policy republish failed and has not yet converged
	// (#3780). A scheduler window transition republishes enforcement; a
	// swallowed failure leaves stale enforcement live past the window (a
	// permit still forwarding, or a scheduled block that never engaged).
	// Backs the xpf_scheduler_republish_failed gauge (0/1, no labels).
	// Optional; if nil, the gauge is not emitted.
	SchedulerRepublishFailedFn func() bool

	// HelperCrashEpisodesFn returns the #8397 monotonic count of unexpected
	// exits of userspace-dataplane helpers that reached readiness, feeding
	// xpf_dataplane_helper_crash_episodes_total. It increments at each such
	// exit, including during a sustained crash loop before recovery is journaled;
	// failures before readiness are excluded.
	// Wired independently of the dataplane accessor chain because the metric
	// must stay readable when the dataplane is NOT loaded — "has this helper
	// been crashing?" is most worth answering exactly then. nil disables it.
	HelperCrashEpisodesFn func() int

	// ForwardingSupportedFn reports whether the userspace dataplane is
	// forwarding transit, feeding xpf_dataplane_forwarding_supported (#8447).
	// nil disables the metric -- deliberately, so a daemon that cannot see the
	// dataplane emits no series rather than a fabricated 1.
	ForwardingSupportedFn func() bool
	// IpsecCaptureWitnessFn exposes the authenticated S5 actor counters. A nil
	// callback means this daemon has no authoritative actor surface; an
	// available snapshot with zero counters is an authoritative zero.
	IpsecCaptureWitnessFn func() IpsecCaptureWitness
	// SchedulerRepublishStaleSecondsFn returns how long the current
	// scheduler-republish failure streak has gone unconverged, in
	// seconds (0 when healthy) (#3780). Backs the
	// xpf_scheduler_republish_stale_seconds gauge. Optional; if nil, the
	// gauge is not emitted.
	SchedulerRepublishStaleSecondsFn func() float64
	// SchedulerRepublishFailClosedFn reports whether the scheduler's bounded-age
	// republish failure latch is set (#5669). The scheduler state is forced
	// inactive, but a wedged dataplane may still enforce the last-known schedule
	// and permit traffic (#10906). Backs xpf_scheduler_republish_fail_open_stale
	// and the deprecated xpf_scheduler_republish_fail_closed alias (0/1, no
	// labels). Optional; if nil, neither gauge is emitted.
	SchedulerRepublishFailClosedFn func() bool
	// FeedsFn surfaces live dynamic-address feed status for the
	// xpf_feed_seconds_since_last_success / xpf_feed_stale gauges (#2050).
	// A feed that has never fetched successfully, or whose last-good
	// snapshot is being retained as stale, is the operator's signal that an
	// enforced address set is frozen (retain-forever default). Optional; if
	// nil, the feed gauges are omitted.
	FeedsFn func() map[string]feeds.FeedInfo
	// SyslogDropsFn surfaces per-collector remote-syslog drop counters for the
	// xpf_syslog_messages_dropped_total family (#9165). Before it, all three
	// SyslogClient drop accessors had ZERO production readers: a counted drop
	// reached an operator only through the package's own ≤1/s slog.Warn, so a
	// rate-limited warning left no trace at all. Syslog is where an operator
	// looks AFTER an incident, and a dead collector means that record does not
	// exist — while a `show` still renders the collector as configured.
	// Optional; if nil, the family is omitted.
	SyslogDropsFn func() []logging.SyslogDropStat
	// AuditLogStatsFn surfaces cumulative local audit-log loss, rotation,
	// queue-drop, and recovery counters (event-mode security log and flow
	// traceoptions) for the xpf_audit_log_* families (#19508). Optional; if
	// nil, those families are omitted.
	AuditLogStatsFn func() []logging.AuditLogStat
	// BMPStatusFn returns the RFC 7854 BMP receiver status and optional
	// prefix provenance entries for /api/v1/state/bmp and /metrics (#19579).
	BMPStatusFn func(includeProvenance bool, limit int) bmp.StatusSnapshot
	// ForwardingMgrFn returns the intent-based weighted forwarding-groups
	// manager for /api/v1/state/forwarding, admin control, explain, and /metrics (#19579).
	ForwardingMgrFn func() *forwarding.Manager
	// SNMPServeBudgetStatsFn returns SNMP request shedding, source-bucket
	// eviction, and tracked-source counts for the xpf_snmp_* telemetry.
	// Optional; nil omits these metrics when SNMP is not wired.
	SNMPServeBudgetStatsFn func() (shed, evictions, trackedSources uint64)
	// FabricConnStatsFn returns the fabric gRPC listener's #16478
	// connection-bound refusals and current occupancy for the
	// xpf_fabric_conn_* telemetry. The daemon owns the grpcapi.Server; the
	// API reads it through this function so the api package does not import
	// grpcapi. Optional; if nil, the family reports zeros (always emitted).
	FabricConnStatsFn func() (refusals uint64, active int64)
	// GeoIPStatusFn surfaces GeoIP database status for xpf_geoip_* Prometheus
	// telemetry (#19584). Optional; if nil, the family is omitted.
	GeoIPStatusFn func() geoip.Status
	// GeoIPViewFn captures an atomic, generation-identified GeoIP LookupView
	// for REST /api/v1/security/match-policies simulation (#19639).
	GeoIPViewFn func() geoip.LookupView
	// DDNSStatsFn surfaces the DHCP dynamic-DNS counter snapshot for the
	// xpf_dhcp_ddns_* metric family (#1387 inc-2). The daemon owns the
	// always-on DDNS manager; the API reads it through this function so the
	// api package does not import the manager type. Optional; if nil (or it
	// returns nil), the family is omitted.
	DDNSStatsFn func() *dhcpserver.DDNSStats
	// PCPStatsFn surfaces the RFC 6887 PCP server counter snapshot for the
	// xpf_nat_pcp_* metric family (#19582). Optional; nil omits the family.
	PCPStatsFn func() *pcp.Stats
	// NATAttributionStatsFn surfaces the RFC 8158 CGNAT attribution exporter
	// counter snapshot for the xpf_nat_attribution_* metric family (#19581).
	// Optional; nil omits the family.
	NATAttributionStatsFn func() *flowexport.NATAttributionStats
	// SurfaceAStatsFn surfaces the Surface A (router/interface-address) DDNS
	// counter snapshot for the xpf_ddns_surface_a_* metric family (#2691 P2).
	// Optional; if nil (or it returns nil), the family is omitted.
	SurfaceAStatsFn func() *ddns.SurfaceAStats
	// FlowCollectorHealthFn surfaces per-collector NetFlow v9 / IPFIX
	// write-health for the xpf_flow_export_collector_* metric family and
	// the /flow-exporters status endpoint (#2464). Flow export is
	// forensics/compliance data; a collector going silently unreachable
	// (every failed UDP write was debug-logged and dropped) is a
	// production concern, so the per-collector attempt/failure counters and
	// last-error/last-success state are surfaced here. Optional; if nil (or
	// it returns nil), the family is omitted.
	FlowCollectorHealthFn func() []flowexport.ExporterCollectorHealth
	// FlowExportTestFn triggers an on-demand synthetic template + flow record
	// export across all configured collectors for POST /api/v1/flows/export/test (#19588).
	FlowExportTestFn func() ([]flowexport.TestExportResult, error)
	// FlowExportBuildStateFn surfaces per-family flow-export BUILD health for
	// the xpf_flowexport_configured_groups / xpf_flowexport_build_failed gauges
	// (#9166). FlowCollectorHealthFn above cannot answer this: its family is
	// omitted when the health slice is empty, which is exactly what a failed
	// build produces, so a dead exporter and an unconfigured box read the same.
	// Optional; if nil, the build-health gauges are omitted.
	FlowExportBuildStateFn func() []flowexport.BuildState
	// FlowExportBatchStatsFn surfaces the per-exporter pending-batch queue
	// stats (current depth, high-water depth, dropped-at-capacity count) for
	// the xpf_flow_export_batch_* metric family (#3747). The export batch used
	// to be unbounded: a stalled/overrun drain grew memory without bound and
	// with no depth or drop visibility. Optional; if nil (or it returns nil),
	// the family is omitted.
	FlowExportBatchStatsFn func() []flowexport.ExporterBatchStats
	// FlowExportSamplingStatsFn surfaces per-instance sampling decisions
	// (eligible evaluations, selected sessions, zone-filtered sessions and
	// excluded flow-server stanzas) for #13307.
	FlowExportSamplingStatsFn func() []flowexport.SamplingStatsSnapshot
	// FlowExportLiveFeedMissesFn returns live-feed session-store lookup
	// misses for tracked flows (#16760) for
	// xpf_flow_export_live_feed_misses_total. Optional; nil omits it.
	FlowExportLiveFeedMissesFn func() uint64
	// FeedOverlayFn returns the live dynamic-address feed-prefix overlay
	// (#2049): an address-name -> union-of-feed-CIDRs map for the active
	// config, the same view the AF_XDP helper enforces. It is consulted by
	// the `match-policies` simulator (#3042) so a feed-backed policy address
	// token resolves to its live feed prefixes. Optional; if nil the
	// simulator resolves feed-backed names to their static content only.
	FeedOverlayFn func() map[string][]string
	// PolicySchedulerActiveStateFn returns the live per-scheduler map for
	// policy inventory details. Match simulation uses the applied state and
	// latch below so it reflects only a helper-accepted snapshot (#17837).
	PolicySchedulerActiveStateFn func() (map[string]bool, bool)
	// PolicySchedulerAppliedStateAndFailClosedFn returns the scheduler map and
	// latch carried by the last helper-accepted snapshot. Nil/unavailable state
	// remains fail-closed for scheduled permits.
	PolicySchedulerAppliedStateAndFailClosedFn func() (map[string]bool, bool)
	// HAActiveFn reports whether THIS node is the active cluster member for
	// the default resource group, surfaced as the session ha_active field
	// (#3419 M6), mirroring the gRPC contract (server_sessions.go
	// IsLocalPrimary(0)). Optional; if nil the session view reports
	// ha_active=true (the standalone default).
	HAActiveFn func() bool
	// HAActiveRGFn reports local primary state for a specific redundancy
	// group (#15236 A52-03); known=false means the group is unknown and
	// ha_active must not be guessed from RG0. Optional; nil keeps the
	// legacy HAActiveFn behaviour for standalone/test servers.
	HAActiveRGFn func(rg int) (primary bool, known bool)
	// NodeIDFn returns this node's cluster id (0 standalone), stamped on the
	// REST session list/summary/clear responses so an operator knows WHICH
	// node a result came from (#3423 M5). Optional; if nil node_id reports 0.
	NodeIDFn func() int
	// ClusterSessionFn returns the HA-aware session service (the live gRPC
	// server) so the REST clear/list/summary handlers share the gRPC peer
	// fan-out path (#3423). It is resolved lazily, at request time, so the
	// daemon can wire a gRPC server constructed AFTER the REST server.
	// Optional; if nil (or it returns nil) the handlers stay local-only.
	ClusterSessionFn func() ClusterSessionService
	// ClusterRGMonitorFailuresFn returns every configured redundancy group's
	// current monitor failures through the callback-free cluster accessor
	// (cluster.Manager.MonitorFailuresByGroup, #19169) — NEVER GroupStates,
	// which runs transfer-readiness probes. Backs the per-RG
	// xpf_cluster_rg_member_shim_debt{rg} gauge (#19170). Optional; nil (or an
	// empty slice on standalone nodes) omits the family.
	ClusterRGMonitorFailuresFn func() []cluster.GroupMonitorFailures
	// ClusterGARPBurstSendErrorsFn returns the cumulative count of failover
	// GARP/NA follow-up burst frames that failed to send (cluster.BurstSendErrors,
	// #2623/#17327). Lock-free atomic read backing
	// xpf_cluster_garp_burst_send_errors_total. Optional; nil omits the family.
	ClusterGARPBurstSendErrorsFn func() uint64
	// CNIMgrFn returns the ephemeral CNI pod port manager for
	// /api/v1/cni/{attach,detach,ports} (#19808). Optional; nil fails closed with 503.
	CNIMgrFn func() CNIManager
}

// Server is the HTTP API server.
type Server struct {
	// httpServers / httpsServers are the construction-time leg templates
	// (#14583: one per bind address — a dual-stack web-management interface
	// binds one listener per family). Accessors below expose the first entry
	// as httpServer / httpsServer for the single-address readers and tests.
	httpServers  []*http.Server
	httpsServers []*http.Server
	// auth is the LIVE authentication snapshot, read atomically on EVERY request
	// by the middleware so a day-2 web-management commit that tightens or revokes
	// credentials takes effect on the very next request WITHOUT rebinding the
	// listener or restarting the daemon (#5866). nil = no authentication (the
	// #4047/#5127 loopback clamp guarantees a nil-auth listener is loopback-only).
	// ReplaceAuth swaps it; a bind-address/port/TLS change instead goes through a
	// make-before-break listener rebuild (managementReconciler).
	auth atomic.Pointer[AuthConfig]
	// metricsGate is the #16072 loopback /metrics gate intent, independent
	// of the credential snapshot: it must survive credential filtering
	// (expiry, tolerant load) that leaves auth nil, so /metrics fails
	// closed instead of silently reopening. Live legs follow it; a retired
	// leg's slot pins it (tighten-only). Published by
	// ReplaceMetricsRequireAuth, never by ReplaceAuth.
	metricsGate atomic.Bool
	// authThrottle is shared across the HTTP/HTTPS legs and survives listener
	// rebuilds. Its keys are source IP plus claimed account, with a second
	// source-only budget to stop username rotation (#10825).
	authThrottleMu sync.Mutex
	authThrottle   *authFailureTracker
	// #5866 per-listener lifecycle: the HTTP and HTTPS listeners are managed
	// INDEPENDENTLY so a day-2 TLS enable/disable or HTTPS-bind change rebinds
	// ONLY the HTTPS leg while the live HTTP listener keeps serving (and an HTTP
	// bind change rebinds only the HTTP leg). Rebinding the whole server would
	// re-bind a socket the retiring server still holds (EADDRINUSE), so a same-
	// port change could never converge — the bug this replaces. sharedBase is the
	// pre-auth mux+collector+CSRF handler both legs wrap (per-listener auth gate
	// via listenerHandler), so the #4162 shared scrape limiter / session cache is
	// preserved across a rebind. certGen loads the configured custom pair or
	// the durable system-generated pair; an out-of-window generated pair is
	// re-minted, while an invalid custom pair is refused. A valid durable pair
	// is retained across rebinds to avoid churning client trust.
	// bindHost is the listener's host (net.SplitHostPort of the bind addr); at
	// FIRST mint it lands a non-loopback management IP in the cert SANs (#5719).
	// A later bind change is NOT re-minted — a loaded cert whose SANs miss the
	// new bind host is warned about (generateSelfSignedCertAt), not re-served
	// silently.
	// ifindexByName resolves a netdev name to its kernel ifindex when building
	// the session {ifindex, VLAN} -> interface-name table. nil means the real
	// kernel lookup; tests inject a fixed table so the session-identity paths
	// are exercisable without real netdevs (mirrors grpcapi).
	ifindexByName         func(string) (int, error)
	allowedHosts          []string
	allowedHostIPs        []netip.Addr
	sharedBase            http.Handler
	certGen               func(bindHosts []string) (tls.Certificate, *x509.Certificate, error)
	tlsCertificateSlot    managementTLSCertificateSlot
	tlsCertificateFiles   atomic.Pointer[managementTLSCertificateFiles]
	httpsBindHosts        func() []string
	httpsCertHosts        atomic.Pointer[httpsCertHostSnapshot]
	tlsCertificateInvalid atomic.Bool
	tlsDesired            atomic.Bool
	// tlsDesiredConfigured is the operator-configured desire (Config.TLS
	// with HTTPS addrs, or the last ReconcileHTTPS desire). tlsDesired is
	// armed only once an HTTPS leg has actually been built (#15667): a
	// boot whose initial cert load fails must leave tlsDesired false so
	// daemon retry terms keyed on HTTPSServing drive ReconcileHTTPS,
	// while the monitor (gated on tlsDesiredConfigured) still retries.
	tlsDesiredConfigured atomic.Bool
	httpsDesiredAddrs    []string
	tlsNow               func() time.Time
	tlsCheckInterval     time.Duration
	tlsMonitorOnce       sync.Once
	tlsMonitorCancel     context.CancelFunc
	tlsMonitorWG         sync.WaitGroup
	tlsCertificateMu     sync.Mutex
	lifeMu               sync.Mutex      // guards httpLegs/httpsLegs/rootCtx across reconciles
	rootCtx              context.Context // daemon lifetime; every leg drains on its cancel
	wg                   sync.WaitGroup  // joins EVERY serve goroutine (live + retiring legs)
	httpLegs             []*listenerLeg  // live HTTP listener legs, one per bind address (#14583)
	httpsLegs            []*listenerLeg  // live HTTPS listener legs, one per bind address (#14583)
	// httpSlots / httpsSlots are the credential slots of the legs Start launches
	// from the construction-time servers (#5561 round 14). Every leg gets one;
	// a live slot follows s.auth, a retired one is pinned. See authSlot.
	httpSlots  []*authSlot
	httpsSlots []*authSlot
	// retiring holds the legs that have been asked to stop but have not finished
	// draining. Their slots are pinned, and ReplaceAuth keeps tightening them so
	// a revocation still reaches a listener on its way out. Guarded by retireMu
	// — NOT lifeMu, which Server.Wait holds across the whole drain.
	retireMu sync.Mutex
	retiring []*listenerLeg
	// listen is the listener factory (#5866): Config.ListenFunc or net.Listen. A
	// test injects a fake so the make-before-break reconcile is exercised without
	// binding real ports.
	listen func(network, address string) (net.Listener, error)
	// bindDevices is Config.BindDevices as an atomic snapshot (#16709):
	// listenAddr consults it on every bind so a day-2 device-scope change
	// rebinds through the new scope without bouncing legs whose scope is
	// unchanged. Replaced wholesale (never mutated) by SetBindDevices; the
	// pointer makes the hot read lock-free. Nil (bare &Server{} fixtures)
	// means no leg is device-scoped.
	bindDevices atomic.Pointer[bindDeviceMap]
	// customListen marks an injected Config.ListenFunc (#16709). The
	// production default (net.Listen) is applied through the VRF-aware
	// listenAddr; an injected factory always wins so tests model bind
	// outcomes without real socket options.
	customListen bool
	// legDevices records, per live leg address, the SO_BINDTODEVICE
	// device that leg was bound with ("" = unscoped), so reconcile can
	// tell a same-address leg with the wrong scope from a converged one
	// (#16709). legIfIndexes records the exact kernel ifindex pinned onto
	// each device-scoped socket at bind time (#19561). Both guarded by
	// lifeMu; written only via recordLegDevice.
	legDevices          map[string]string
	legIfIndexes        map[string]int
	bindDeviceIfIndexFn func(device string) (int, bool, error)
	// connGate bounds concurrent accepted connections across every REST
	// leg (#16081, conn_bound_16081.go). An atomic pointer because bare
	// &Server{} test fixtures never install one (nil = unwrapped/no-op)
	// while NewServer always does; reads happen on the accept path, which
	// must not take lifeMu.
	connGate atomic.Pointer[apiConnGate]
	// peerLookupFn is Config.PeerLookupFn; nil means authz.LookupPeer (#5561).
	peerLookupFn func(client, server net.Addr) authz.PeerIdentity
	// peerLocalityFn is Config.PeerLocalityFn; nil means
	// authz.PeerCouldBeLocalNow (#5561).
	peerLocalityFn func(client, server net.Addr) bool
	store          *configstore.Store
	// restSessions binds each live REST config-session token to the binding
	// key of the principal that minted it and the store holder epoch of that
	// mint (#16069). Guarded by restSessionsMu; enter/exit hold that mutex
	// across the store holder transition so bind/unbind are generation-checked
	// against the same lock. Lazily allocated so &Server{store: ...} test
	// fixtures need no setup.
	restSessionsMu sync.Mutex
	restSessions   map[string]restSessionBinding
	dp             apiRuntimeDataPlane
	fwdSampler     *fwdstatus.Sampler
	eventBuf       *logging.EventBuffer
	routing        *routing.Manager
	ephemeralRIB   *routing.EphemeralRIB
	frr            *frr.Manager
	ipsec          *ipsec.Manager
	dhcp           *dhcp.Manager
	vrrpMgr        *vrrp.Manager
	// #8321 finding 15: see Config.VRRPLocalPrioritiesFn.
	vrrpLocalPrioritiesFn    func() map[int]int
	commitFn                 func(ctx context.Context, authority configstore.CommitAuthority, comment string) (*config.Config, error)
	commitReceiptFn          func(ctx context.Context, authority configstore.CommitAuthority, comment string) (configstore.CommitReceipt, error)
	commitConfirmedFn        func(ctx context.Context, authority configstore.CommitAuthority, minutes int) (*config.Config, error)
	commitConfirmedReceiptFn func(ctx context.Context, authority configstore.CommitAuthority, minutes int) (configstore.CommitReceipt, error)
	compileHealthFn          func() CompileHealthSnapshot
	bootstrapImportFn        func() BootstrapImportSnapshot
	binaryUpgradeStatusFn    func() BinaryUpgradeStatusSnapshot
	// #7181/#17323: applied state of the host-inbound nft surface; nil = unwired.
	hostInboundAppliedFn                 func() hostinbound.Applied
	configPersistDegradedFn              func() bool
	earlyInputGuardSwapFailedFn          func() bool
	configApplyDebtFn                    func() (bool, uint64, string)
	rollbackHistoryDegradedFn            func() bool
	journalPermsDegradedFn               func() bool
	journalLegacyScrubDegradedFn         func() bool
	archiveHealthFn                      func() configstore.ArchiveHealth
	neighborPhaseAgeFn                   func() map[string]float64
	frrReloadDegradedFn                  func() bool
	frrQuarantinedRouteMapsFn            func() []string
	frrNarrowedPolicyChainsFn            func() []string
	frrNarrowedPolicyChainsDenySafeFn    func() []string
	frrNarrowedPolicyChainShapesFn       func() map[string]int
	natLenientTerminalActionRulesFn      func() []string
	ipsecCaptureWitnessFn                func() IpsecCaptureWitness
	ipsecRebindPendingFn                 func() bool
	interfaceLinkSnapshotPendingFn       func() bool
	hostInboundConntrackRevocationOwedFn func() bool
	hostInboundConntrackFlushFailuresFn  func() uint64
	hostInboundTCPlooseDisabledFn        func() bool
	hostInboundTCPloosePostureFailuresFn func() uint64
	snmpTrapStatsFn                      func() (enqueued, sent, dropped uint64)
	managedServiceReloadOwedFn           func() map[string]bool
	managedServiceReloadFailuresFn       func() map[string]uint64
	remoteArchiveStatusFn                func() (uint64, uint64)
	raDeadSenderPendingFn                func() bool
	proxyARPUnresolvedFn                 func() bool
	fabricOverlayMissingFn               func() bool
	managementListenerDownFn             func() bool
	managementListenersFn                func() sysservices.Listeners
	schedulerRepublishFailedFn           func() bool
	helperCrashEpisodesFn                func() int
	forwardingSupportedFn                func() bool
	schedulerRepublishStaleSecondsFn     func() float64
	schedulerRepublishFailClosedFn       func() bool
	ipmonStatusFn                        func() []ipmon.PolicyStatus
	lbMgr                                *lb.Manager
	tailscaleStatusFn                    func() tailscale.Status
	ipmonActuationFailuresFn             func() uint64
	routeListenerMarksFn                 func() uint64
	routeListenerRepublishesFn           func() uint64
	eventActionStatsFn                   func() eventengine.Stats
	rpmPinFailedFn                       func() float64
	feedsFn                              func() map[string]feeds.FeedInfo
	syslogDropsFn                        func() []logging.SyslogDropStat
	auditLogStatsFn                      func() []logging.AuditLogStat
	bmpStatusFn                          func(includeProvenance bool, limit int) bmp.StatusSnapshot
	cniMgrFn                             func() CNIManager
	forwardingMgrFn                      func() *forwarding.Manager
	snmpServeBudgetStatsFn               func() (shed, evictions, trackedSources uint64)
	fabricConnStatsFn                    func() (uint64, int64)
	geoIPStatusFn                        func() geoip.Status
	geoIPViewFn                          func() geoip.LookupView
	ddnsStatsFn                          func() *dhcpserver.DDNSStats
	surfaceAStatsFn                      func() *ddns.SurfaceAStats
	pcpStatsFn                           func() *pcp.Stats
	natAttributionStatsFn                func() *flowexport.NATAttributionStats
	flowCollectorHealthFn                func() []flowexport.ExporterCollectorHealth
	flowExportTestFn                     func() ([]flowexport.TestExportResult, error)
	nicStatsFn                           func(string) nicstats.HWDrops
	rateHistory                          *RateHistory
	rateSamplerOnce                      sync.Once
	rateSamplerCancel                    atomic.Pointer[context.CancelFunc]
	rateSamplerWG                        sync.WaitGroup
	flowExportBuildStateFn               func() []flowexport.BuildState
	flowExportBatchStatsFn               func() []flowexport.ExporterBatchStats
	flowExportSamplingStatsFn            func() []flowexport.SamplingStatsSnapshot
	flowExportLiveFeedMissesFn           func() uint64
	feedOverlayFn                        func() map[string][]string
	policySchedActiveFn                  func() (map[string]bool, bool)
	policySchedAppliedFn                 func() (map[string]bool, bool)
	haActiveFn                           func() bool
	haActiveRGFn                         func(rg int) (bool, bool)
	nodeIDFn                             func() int
	clusterSessionFn                     func() ClusterSessionService
	clusterRGMonitorFailuresFn           func() []cluster.GroupMonitorFailures
	clusterGARPBurstSendErrorsFn         func() uint64
	startTime                            time.Time
}

// Management HTTP/HTTPS server timeouts (M-6). Both http.Server literals used
// to set only Addr/Handler(/TLSConfig), leaving every timeout field zero (no
// limit). Header reads happen BEFORE the auth gate, so a pre-auth slowloris —
// N connections dribbling request headers or a request body one byte at a time
// — could pin a goroutine/socket per connection indefinitely and wedge the
// control-plane API once web-management binds a non-loopback interface (gosec
// G112/G114). The read-side timeouts below are the slowloris-critical defense.
//
// WriteTimeout is deliberately left UNSET (0 = unlimited): the SSE event/log
// streams (GET /api/v1/events/stream, /api/v1/logs/stream) are long-lived, and
// a full metrics or session-table scrape is a large, legitimately slow
// response. A WriteTimeout would sever those.
//
// #6809 CORRECTION. This block used to add "the response side is bounded by
// per-handler context deadlines instead", and that is not true in the way it
// reads. A context deadline bounds the handler's own WORK; it does not
// interrupt a write already blocked in the kernel because the peer stopped
// reading. Cancelling a context frees whatever the handler owns downstream — a
// child process, a map lock — but the goroutine stays parked in Write until a
// SOCKET write deadline fires. Only http.ResponseController.SetWriteDeadline
// (or a global WriteTimeout, which is what SSE rules out) does that.
//
// So an endpoint that streams to a client which stays CONNECTED but stops
// reading needs its own per-write deadline. /api/routing/bgp?type=routes
// carries one (bgpStreamWriteDeadline, routing.go) because it also pins a
// vtysh child behind the blocked write. Any future streaming endpoint has to
// make the same arrangement explicitly; leaving WriteTimeout unset is a
// deliberate trade that moves the bound to the handler, not a bound that
// happens automatically.
const (
	// apiReadHeaderTimeout bounds the time to read the request headers — the
	// slow-header slowloris defense, and the pre-auth guard since header read
	// precedes the auth gate.
	apiReadHeaderTimeout = 10 * time.Second
	// apiReadTimeout bounds the time to read the ENTIRE request (headers +
	// body) — the slow-body slowloris defense. 30s is generous for any
	// legitimate mutation body (bodies are small; capped by
	// maxRequestBodyBytes) while cutting off a dribbled body.
	apiReadTimeout = 30 * time.Second
	// apiIdleTimeout caps how long an idle keep-alive connection is held open
	// awaiting the next request.
	apiIdleTimeout = 120 * time.Second
	// apiMaxHeaderBytes bounds total request header size so an attacker cannot
	// buffer unbounded header data before the timeouts fire.
	apiMaxHeaderBytes = 1 << 20 // 1 MiB

	// metricsScrapeTimeout is promhttp's response timeout for each scrape.
	// The shared session census deliberately runs independently of the scrape
	// that starts it so it can complete into cache for healthy joiners and
	// later requests.
	metricsScrapeTimeout = 10 * time.Second
	// metricsMaxInFlight bounds concurrent /metrics collector passes (#4162).
	// metricsHandler owns this slot until Collect returns, even if promhttp has
	// already sent a timeout response; excess scrapes receive 503 before a
	// collector pass starts.
	metricsMaxInFlight = 3
)

// NewServer creates a new API server.
func NewServer(cfg Config) *Server {
	s := &Server{
		store:                                cfg.Store,
		dp:                                   cfg.DP,
		fwdSampler:                           cfg.FwdSampler,
		eventBuf:                             cfg.EventBuf,
		routing:                              cfg.Routing,
		frr:                                  cfg.FRR,
		ipsec:                                cfg.IPsec,
		dhcp:                                 cfg.DHCP,
		vrrpMgr:                              cfg.VRRPMgr,
		vrrpLocalPrioritiesFn:                cfg.VRRPLocalPrioritiesFn,
		commitFn:                             cfg.CommitFn,
		commitReceiptFn:                      cfg.CommitReceiptFn,
		commitConfirmedFn:                    cfg.CommitConfirmedFn,
		commitConfirmedReceiptFn:             cfg.CommitConfirmedReceiptFn,
		compileHealthFn:                      cfg.CompileHealthFn,
		bootstrapImportFn:                    cfg.BootstrapImportFn,
		binaryUpgradeStatusFn:                cfg.BinaryUpgradeStatusFn,
		hostInboundAppliedFn:                 cfg.HostInboundAppliedFn,
		configPersistDegradedFn:              cfg.ConfigPersistDegradedFn,
		earlyInputGuardSwapFailedFn:          cfg.EarlyInputGuardSwapFailedFn,
		rollbackHistoryDegradedFn:            cfg.RollbackHistoryDegradedFn,
		archiveHealthFn:                      cfg.ArchiveHealthFn,
		journalPermsDegradedFn:               cfg.JournalPermsDegradedFn,
		journalLegacyScrubDegradedFn:         cfg.JournalLegacyScrubDegradedFn,
		configApplyDebtFn:                    cfg.ConfigApplyDebtFn,
		neighborPhaseAgeFn:                   cfg.NeighborPhaseAgeFn,
		frrReloadDegradedFn:                  cfg.FRRReloadDegradedFn,
		frrQuarantinedRouteMapsFn:            cfg.FRRQuarantinedRouteMapsFn,
		frrNarrowedPolicyChainsFn:            cfg.FRRNarrowedPolicyChainsFn,
		frrNarrowedPolicyChainsDenySafeFn:    cfg.FRRNarrowedPolicyChainsDenySafeFn,
		frrNarrowedPolicyChainShapesFn:       cfg.FRRNarrowedPolicyChainShapesFn,
		natLenientTerminalActionRulesFn:      cfg.NATLenientTerminalActionRulesFn,
		ipsecCaptureWitnessFn:                cfg.IpsecCaptureWitnessFn,
		ipsecRebindPendingFn:                 cfg.IPsecRebindPendingFn,
		interfaceLinkSnapshotPendingFn:       cfg.InterfaceLinkSnapshotPendingFn,
		hostInboundConntrackRevocationOwedFn: cfg.HostInboundConntrackRevocationOwedFn,
		hostInboundConntrackFlushFailuresFn:  cfg.HostInboundConntrackFlushFailuresFn,
		hostInboundTCPlooseDisabledFn:        cfg.HostInboundTCPlooseDisabledFn,
		snmpTrapStatsFn:                      cfg.SNMPTrapStatsFn,
		hostInboundTCPloosePostureFailuresFn: cfg.HostInboundTCPloosePostureFailuresFn,
		managedServiceReloadOwedFn:           cfg.ManagedServiceReloadOwedFn,
		managedServiceReloadFailuresFn:       cfg.ManagedServiceReloadFailuresFn,
		remoteArchiveStatusFn:                cfg.RemoteArchiveStatusFn,
		raDeadSenderPendingFn:                cfg.RADeadSenderPendingFn,
		proxyARPUnresolvedFn:                 cfg.ProxyARPUnresolvedFn,
		fabricOverlayMissingFn:               cfg.FabricOverlayMissingFn,
		managementListenerDownFn:             cfg.ManagementListenerDownFn,
		managementListenersFn:                cfg.ManagementListenersFn,
		schedulerRepublishFailedFn:           cfg.SchedulerRepublishFailedFn,
		helperCrashEpisodesFn:                cfg.HelperCrashEpisodesFn,
		forwardingSupportedFn:                cfg.ForwardingSupportedFn,
		schedulerRepublishStaleSecondsFn:     cfg.SchedulerRepublishStaleSecondsFn,
		schedulerRepublishFailClosedFn:       cfg.SchedulerRepublishFailClosedFn,
		ipmonStatusFn:                        cfg.IPMonStatusFn,
		lbMgr:                                cfg.LBMgr,
		tailscaleStatusFn:                    cfg.TailscaleStatusFn,
		ipmonActuationFailuresFn:             cfg.IPMonActuationFailuresFn,
		routeListenerMarksFn:                 cfg.RouteListenerMarksFn,
		routeListenerRepublishesFn:           cfg.RouteListenerRepublishesFn,
		eventActionStatsFn:                   cfg.EventActionStatsFn,
		rpmPinFailedFn:                       cfg.RPMPinFailedFn,
		feedsFn:                              cfg.FeedsFn,
		syslogDropsFn:                        cfg.SyslogDropsFn,
		auditLogStatsFn:                      cfg.AuditLogStatsFn,
		bmpStatusFn:                          cfg.BMPStatusFn,
		forwardingMgrFn:                      cfg.ForwardingMgrFn,
		snmpServeBudgetStatsFn:               cfg.SNMPServeBudgetStatsFn,
		fabricConnStatsFn:                    cfg.FabricConnStatsFn,
		geoIPStatusFn:                        cfg.GeoIPStatusFn,
		geoIPViewFn:                          cfg.GeoIPViewFn,
		ddnsStatsFn:                          cfg.DDNSStatsFn,
		surfaceAStatsFn:                      cfg.SurfaceAStatsFn,
		pcpStatsFn:                           cfg.PCPStatsFn,
		natAttributionStatsFn:                cfg.NATAttributionStatsFn,
		flowCollectorHealthFn:                cfg.FlowCollectorHealthFn,
		flowExportTestFn:                     cfg.FlowExportTestFn,
		nicStatsFn:                           cfg.NICStatsFn,
		rateHistory:                          NewRateHistory(),
		flowExportBuildStateFn:               cfg.FlowExportBuildStateFn,
		flowExportBatchStatsFn:               cfg.FlowExportBatchStatsFn,
		flowExportSamplingStatsFn:            cfg.FlowExportSamplingStatsFn,
		flowExportLiveFeedMissesFn:           cfg.FlowExportLiveFeedMissesFn,
		feedOverlayFn:                        cfg.FeedOverlayFn,
		policySchedActiveFn:                  cfg.PolicySchedulerActiveStateFn,
		policySchedAppliedFn:                 cfg.PolicySchedulerAppliedStateAndFailClosedFn,
		haActiveFn:                           cfg.HAActiveFn,
		haActiveRGFn:                         cfg.HAActiveRGFn,
		nodeIDFn:                             cfg.NodeIDFn,
		clusterSessionFn:                     cfg.ClusterSessionFn,
		clusterRGMonitorFailuresFn:           cfg.ClusterRGMonitorFailuresFn,
		clusterGARPBurstSendErrorsFn:         cfg.ClusterGARPBurstSendErrorsFn,
		cniMgrFn:                             cfg.CNIMgrFn,
		startTime:                            time.Now(),
	}
	// #5866: seed the live auth snapshot; the middleware reads it atomically per
	// request so ReplaceAuth can swap credentials without rebinding the listener.
	initialAuth := cfg.Auth
	if initialAuth != nil && cfg.MetricsRequireAuth {
		// #16072: never alias (or mutate) the caller's snapshot.
		dup := *initialAuth
		dup.MetricsRequireAuth = true
		initialAuth = &dup
	}
	s.auth.Store(initialAuth)
	// #16072 fold: the gate intent lives outside the snapshot so credential
	// filtering that nils Auth cannot drop it.
	s.metricsGate.Store(cfg.MetricsRequireAuth || (initialAuth != nil && initialAuth.MetricsRequireAuth))
	// #5866: the listener factory (Config.ListenFunc or net.Listen).
	s.listen = cfg.ListenFunc
	s.customListen = cfg.ListenFunc != nil
	if s.listen == nil {
		s.listen = net.Listen
	}
	if len(cfg.BindDevices) > 0 {
		s.bindDevices.Store(&bindDeviceMap{m: cloneBindDevices(cfg.BindDevices)})
	}
	s.bindDeviceIfIndexFn = cfg.BindDeviceIfIndexFn
	// #16081: bound concurrent connections across every REST leg. Installed
	// here (not lazily) so every NewServer-built server — Start legs,
	// reconcile legs and the Run/serveBound path alike — shares one gate.
	s.connGate.Store(newAPIConnGate(apiMaxConnsTotal, apiMaxConnsPerSource))
	// #5561: the peer-identity resolver behind the authorization gate. nil
	// means the real kernel socket-table lookup (authz.LookupPeer), and nil
	// PeerLocalityFn means the real fresh enumeration
	// (authz.PeerCouldBeLocalNow) the credential row re-derives locality with.
	s.peerLookupFn = cfg.PeerLookupFn
	s.peerLocalityFn = cfg.PeerLocalityFn
	s.allowedHosts, s.allowedHostIPs = normalizeAllowedHosts(cfg.AllowedHosts)

	// #19597: never fabricate an applier-less in-memory fallback RIB when
	// cfg.Routing is nil or lacks a live FIB applier. Explicit cfg.EphemeralRIB
	// injection remains supported for tests, while degraded production servers
	// leave s.ephemeralRIB nil so ephemeral REST endpoints fail closed with 503.
	switch {
	case cfg.EphemeralRIB != nil:
		s.ephemeralRIB = cfg.EphemeralRIB
	case cfg.Routing != nil && cfg.Routing.EphemeralRIB() != nil && cfg.Routing.EphemeralRIB().HasApplier():
		s.ephemeralRIB = cfg.Routing.EphemeralRIB()
	}
	if cfg.EphemeralRIB == nil && s.ephemeralRIB != nil {
		s.ephemeralRIB.SetTableResolver(s.ephemeralRIBTableResolver)
	}

	mux := http.NewServeMux()

	// Health + metrics
	mux.HandleFunc("GET /health", s.healthHandler)

	// Embedded read-only Web UI status dashboard (#19588)
	mux.HandleFunc("GET /{$}", s.webUIIndexHandler)
	mux.HandleFunc("GET /static/{file}", s.webUIStaticHandler)

	// Prometheus metrics with isolated registry
	collector := newCollector(s)
	mux.Handle("GET /metrics", newMetricsHandler(collector, metricsScrapeTimeout))

	// REST API v1
	mux.HandleFunc("GET /api/v1/status", s.statusHandler)
	mux.HandleFunc("GET /api/v1/statistics/global", s.globalStatsHandler)
	mux.HandleFunc("GET /api/v1/statistics/interfaces", s.ifaceStatsHandler)
	mux.HandleFunc("GET /api/v1/statistics/zones", s.zoneStatsHandler)
	mux.HandleFunc("GET /api/v1/security/zones", s.zonesHandler)
	mux.HandleFunc("GET /api/v1/security/policies", s.policiesHandler)
	mux.HandleFunc("GET /api/v1/security/sessions", s.sessionsHandler)
	mux.HandleFunc("GET /api/v1/security/sessions/summary", s.sessionSummaryHandler)
	mux.HandleFunc("GET /api/v1/security/nat/source", s.natSourceHandler)
	mux.HandleFunc("GET /api/v1/security/nat/destination", s.natDestHandler)
	mux.HandleFunc("GET /api/v1/security/nat/deterministic", s.natDeterministicHandler)
	mux.HandleFunc("GET /api/v1/security/screen", s.screenHandler)
	mux.HandleFunc("GET /api/v1/security/events", s.eventsHandler)
	mux.HandleFunc("GET /api/v1/interfaces", s.interfacesHandler)
	mux.HandleFunc("GET /api/v1/state/bridge-domains", s.bridgeDomainsHandler)
	mux.HandleFunc("GET /api/v1/dhcp/leases", s.dhcpLeasesHandler)
	mux.HandleFunc("GET /api/v1/dhcp/identifiers", s.dhcpIdentifiersHandler)
	mux.HandleFunc("GET /api/v1/routes", s.routesHandler)
	mux.HandleFunc("GET /api/v1/state/mpls", s.stateMPLSHandler)
	mux.HandleFunc("GET /api/v1/config", s.configHandler)

	// Routing protocols
	mux.HandleFunc("GET /api/v1/routing/ospf", s.ospfHandler)
	mux.HandleFunc("GET /api/v1/routing/bgp", s.bgpHandler)

	// Ephemeral RIB lease API (#19589)
	mux.HandleFunc("GET /api/v1/routing/ephemeral/sources", s.ephemeralSourcesListHandler)
	mux.HandleFunc("GET /api/v1/routing/ephemeral/sources/{source}", s.ephemeralSourceGetHandler)
	mux.HandleFunc("PUT /api/v1/routing/ephemeral/sources/{source}", s.ephemeralSourcePutHandler)
	mux.HandleFunc("DELETE /api/v1/routing/ephemeral/sources/{source}", s.ephemeralSourceDeleteHandler)
	mux.HandleFunc("POST /api/v1/routing/ephemeral/sources/{source}/routes", s.ephemeralRoutesUpsertHandler)
	mux.HandleFunc("POST /api/v1/routing/ephemeral/sources/{source}/routes:sync", s.ephemeralRoutesSyncHandler)
	mux.HandleFunc("DELETE /api/v1/routing/ephemeral/sources/{source}/routes", s.ephemeralRouteDeleteHandler)
	mux.HandleFunc("GET /api/v1/routing/ephemeral/routes", s.ephemeralRoutesListHandler)

	// IPsec
	mux.HandleFunc("GET /api/v1/security/ipsec/sa", s.ipsecSAHandler)

	// NAT stats
	mux.HandleFunc("GET /api/v1/security/nat/pools", s.natPoolStatsHandler)
	mux.HandleFunc("GET /api/v1/security/nat/rules", s.natRuleStatsHandler)

	// VRRP
	mux.HandleFunc("GET /api/v1/security/vrrp", s.vrrpHandler)

	// Policy match
	mux.HandleFunc("GET /api/v1/security/match", s.matchPoliciesHandler)

	// Interfaces detail
	mux.HandleFunc("GET /api/v1/interfaces/detail", s.interfacesDetailHandler)

	// Session zone-pair summary
	mux.HandleFunc("GET /api/v1/security/sessions/summary/zone-pairs", s.sessionZonePairHandler)

	// Flow-export collector health (#2464) + diagnostic test-export (#19588)
	mux.HandleFunc("GET /api/v1/services/flow-exporters", s.flowExportersHandler)
	mux.HandleFunc("POST /api/v1/flows/export/test", s.flowExportTestHandler)

	// Rolling interface rate history ring (#19588)
	mux.HandleFunc("GET /api/v1/rates", s.ratesHandler)

	// Maglev L4 Load Balancer state & external health-agent lease API (#19580)
	mux.HandleFunc("GET /api/v1/state/lb", s.stateLBHandler)
	mux.HandleFunc("GET /api/v1/state/lb/agents", s.stateLBAgentsHandler)
	mux.HandleFunc("PUT /api/v1/lb/agents/{name}", s.lbAgentPutHandler)
	mux.HandleFunc("DELETE /api/v1/lb/agents/{name}", s.lbAgentDeleteHandler)
	mux.HandleFunc("POST /api/v1/lb/agents/{name}/vips/{vip}/backends:sync", s.lbBackendsSyncHandler)

	// System info
	mux.HandleFunc("GET /api/v1/system/info", s.systemInfoHandler)
	mux.HandleFunc("GET /api/v1/system/buffers", s.systemBuffersHandler)

	// Mutations
	mux.HandleFunc("POST /api/v1/security/sessions/clear", s.clearSessionsHandler)
	mux.HandleFunc("POST /api/v1/security/counters/clear", s.clearCountersHandler)

	// Diagnostics
	mux.HandleFunc("POST /api/v1/diagnostics/ping", s.pingHandler)
	mux.HandleFunc("POST /api/v1/diagnostics/traceroute", s.tracerouteHandler)

	// Config management
	mux.HandleFunc("POST /api/v1/config/enter", s.configEnterHandler)
	mux.HandleFunc("POST /api/v1/config/exit", s.configExitHandler)
	mux.HandleFunc("GET /api/v1/config/status", s.configStatusHandler)
	mux.HandleFunc("POST /api/v1/config/set", s.configSetHandler)
	mux.HandleFunc("POST /api/v1/config/delete", s.configDeleteHandler)
	mux.HandleFunc("POST /api/v1/config/deactivate", s.configDeactivateHandler)
	mux.HandleFunc("POST /api/v1/config/activate", s.configActivateHandler)
	mux.HandleFunc("POST /api/v1/config/load", s.configLoadHandler)
	mux.HandleFunc("POST /api/v1/config/commit", s.configCommitHandler)
	mux.HandleFunc("POST /api/v1/config/commit-check", s.configCommitCheckHandler)
	mux.HandleFunc("POST /api/v1/config/commit-confirmed", s.configCommitConfirmedHandler)
	mux.HandleFunc("POST /api/v1/config/confirm", s.configConfirmHandler)
	mux.HandleFunc("POST /api/v1/config/rollback", s.configRollbackHandler)
	mux.HandleFunc("GET /api/v1/config/show", s.configShowHandler)
	mux.HandleFunc("GET /api/v1/config/export", s.configExportHandler)
	mux.HandleFunc("GET /api/v1/config/show-rollback", s.configShowRollbackHandler)
	mux.HandleFunc("GET /api/v1/config/compare", s.configCompareHandler)
	mux.HandleFunc("GET /api/v1/config/diff", s.configDiffGetHandler)
	mux.HandleFunc("POST /api/v1/config/diff", s.configDiffPostHandler)
	mux.HandleFunc("GET /api/v1/config/history", s.configHistoryHandler)
	mux.HandleFunc("GET /api/v1/config/search", s.configSearchHandler)
	mux.HandleFunc("POST /api/v1/config/annotate", s.configAnnotateHandler)

	// DHCP mutations
	mux.HandleFunc("POST /api/v1/dhcp/identifiers/clear", s.clearDHCPIdentifiersHandler)

	// SSE streaming
	mux.HandleFunc("GET /api/v1/events/stream", s.eventStreamHandler)
	mux.HandleFunc("GET /api/v1/logs/stream", s.logStreamHandler)

	// Generic text show
	mux.HandleFunc("GET /api/v1/show-text", s.showTextHandler)

	// BMP provenance receiver & intent-based weighted forwarding groups (#19579)
	mux.HandleFunc("GET /api/v1/state/bmp", s.bmpStateHandler)
	mux.HandleFunc("GET /api/v1/state/forwarding", s.forwardingStateHandler)
	mux.HandleFunc("PUT /api/v1/forwarding/groups/{group}/members/{member}/admin", s.forwardingAdminPutHandler)
	mux.HandleFunc("DELETE /api/v1/forwarding/groups/{group}/members/{member}/admin", s.forwardingAdminDeleteHandler)
	mux.HandleFunc("POST /api/v1/forwarding/explain", s.forwardingExplainHandler)

	// System actions
	mux.HandleFunc("POST /api/v1/system/action", s.systemActionHandler)

	// In-dataplane AF_XDP capture, stage tracing, and cycle profiler (#19586)
	mux.HandleFunc("POST /api/v1/capture", s.captureHandler)
	mux.HandleFunc("GET /api/v1/trace", s.traceGetHandler)

	// Ephemeral CNI pod port lifecycle (#19808)
	mux.HandleFunc("POST /api/v1/cni/attach", s.cniAttachHandler)
	mux.HandleFunc("POST /api/v1/cni/detach", s.cniDetachHandler)
	mux.HandleFunc("GET /api/v1/cni/ports", s.cniPortsHandler)
	mux.HandleFunc("GET /api/v1/cni/capabilities", s.cniCapabilitiesHandler)
	mux.HandleFunc("POST /api/v1/trace", s.tracePostHandler)
	mux.HandleFunc("GET /api/v1/dataplane/profile", s.profileGetHandler)
	mux.HandleFunc("POST /api/v1/dataplane/profile", s.profilePostHandler)

	// #5055: guard the mutation surface against cross-site credentialed requests
	// (CSRF via browser-ambient Basic auth). This wraps the mux BEFORE auth so it
	// applies to every mutation route whether or not auth is configured; a
	// request that clears auth then hits this guard, so an attacker holding
	// ambient Basic credentials is still blocked from driving a state change from
	// a cross-site page. Safe methods and header-key/Bearer clients are unaffected.
	// #5561: enforce per-principal authorization on every state-changing route
	// INSIDE the cross-site guard, so the order a mutation is evaluated in is
	// (1) does the listener's api-auth policy admit it, (2) is this request of
	// cross-site provenance, (3) is the CALLER allowed to perform this action.
	// Steps 1 and 2 are properties of the request; step 3 is the first one that
	// asks who is making it. (The enumeration listed 1 and 2 the other way round
	// until #6645; the wrapping below is the authority — listenerHandler applies
	// the auth middleware OUTSIDE this handler, so auth runs first. No runtime
	// effect, but a reader reconstructing the order from the comment got it
	// backwards.) It sits inside the auth middleware
	// (applied per listener in listenerHandler) because a valid api-auth
	// credential is one of the identities it considers.
	sharedBase := mutationCrossSiteGuard(s.mutationAuthzGuard(mux))
	// #4162: auth policy belongs to the listener that accepted the request.
	// Keep one mux/collector/CSRF base so HTTP and HTTPS share the scrape
	// limiter and session-gauge cache, then derive an auth wrapper from each
	// listener's configured bind independently. Never infer this from r.Host
	// or the sibling listener: only a literal loopback bind leaves /metrics
	// open when auth is configured. /health remains exempt in the auth gate.
	// #5866: wrap with a middleware that reads the LIVE auth snapshot (s.auth)
	// atomically per request, so ReplaceAuth takes effect on the next request
	// without rebinding. metricsRequireAuth is fixed per listener (its bind
	// address never changes for a given Server; a bind change goes through the
	// make-before-break rebuild, not this swap).
	// #5866: retain the pre-auth base handler + the cert generator so a per-leg
	// rebind (ReconcileHTTP/ReconcileHTTPS) can rebuild a single listener's
	// http.Server for a new bind address without disturbing the sibling leg.
	s.sharedBase = sharedBase
	s.tlsNow = time.Now
	s.tlsCheckInterval = managementTLSCertificateCheckInterval
	s.tlsCertificateFiles.Store(&managementTLSCertificateFiles{
		certificate: cfg.TLSCertificate,
		privateKey:  cfg.TLSPrivateKey,
	})
	if cfg.TLS {
		s.httpsDesiredAddrs = effectiveHTTPSAddrs(cfg)
	}
	s.tlsDesiredConfigured.Store(cfg.TLS && len(effectiveHTTPSAddrs(cfg)) > 0)
	selfSignedDir := cfg.TLSSelfSignedDir
	if selfSignedDir == "" {
		selfSignedDir = getDefaultTLSSelfSignedDir()
	}
	s.certGen = func(bindHosts []string) (tls.Certificate, *x509.Certificate, error) {
		return generateSelfSignedCertAtWithStatusHosts(selfSignedDir, filepath.Join(selfSignedDir, "cert.pem"), filepath.Join(selfSignedDir, "key.pem"), bindHosts)
	}

	s.httpsBindHosts = func() []string {
		var out []string
		for _, addr := range effectiveHTTPSAddrs(cfg) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil || host == "" {
				continue
			}
			out = append(out, host)
		}
		return out
	}
	s.publishHTTPSCertHostSnapshotLocked()

	for _, addr := range effectiveHTTPAddrs(cfg) {
		plan := s.planHTTPLeg(addr)
		s.httpSlots = append(s.httpSlots, plan.slot)
		s.httpServers = append(s.httpServers, plan.srv)
	}

	// Set up HTTPS with the configured or system-generated management certificate.
	if cfg.TLS {
		for _, addr := range effectiveHTTPSAddrs(cfg) {
			plan, err := s.planHTTPSLeg(addr)
			if err != nil {
				slog.Error("failed to prepare HTTPS management certificate; HTTPS unavailable", "err", err)
				break
			}
			s.httpsSlots = append(s.httpsSlots, plan.slot)
			s.httpsServers = append(s.httpsServers, plan.srv)
		}
		s.publishHTTPSCertHostSnapshotLocked()
	}
	return s
}

// effectiveHTTPAddrs / effectiveHTTPSAddrs return the bind set for cfg: the
// explicit multi-address slice when present, else the single Addr/HTTPSAddr
// (#14583). Empty entries are dropped; order is preserved (IPv4 first as the
// daemon resolver emits it).
func effectiveHTTPAddrs(cfg Config) []string {
	return effectiveAddrs(cfg.Addrs, cfg.Addr)
}

func effectiveHTTPSAddrs(cfg Config) []string {
	return effectiveAddrs(cfg.HTTPSAddrs, cfg.HTTPSAddr)
}

func effectiveAddrs(multi []string, single string) []string {
	if len(multi) > 0 {
		out := make([]string, 0, len(multi))
		for _, a := range multi {
			if a != "" {
				out = append(out, a)
			}
		}
		return out
	}
	if single != "" {
		return []string{single}
	}
	return nil
}

// httpServer / httpsServer expose the first construction-time leg template
// for the single-address readers (Run/serveBound, test fixtures that set the
// template directly). Multi-leg serving reads the slices.
func (s *Server) httpServer() *http.Server {
	if len(s.httpServers) > 0 {
		return s.httpServers[0]
	}
	return nil
}

func (s *Server) httpsServer() *http.Server {
	if len(s.httpsServers) > 0 {
		return s.httpsServers[0]
	}
	return nil
}

// setHTTPServerTemplate / setHTTPSServerTemplate replace the construction-time
// templates (test fixtures that install a hand-built server). A nil clears.
func (s *Server) setHTTPServerTemplate(srv *http.Server) {
	if srv == nil {
		s.httpServers = nil
		return
	}
	s.httpServers = []*http.Server{srv}
}

func (s *Server) setHTTPSServerTemplate(srv *http.Server) {
	if srv == nil {
		s.httpsServers = nil
	} else {
		s.httpsServers = []*http.Server{srv}
	}
	s.publishHTTPSCertHostSnapshotLocked()
}

// httpLeg / httpsLeg expose the first live leg for single-address readers
// (test fixtures, test-only helpers). Multi-leg serving reads the slices.
func (s *Server) httpLeg() *listenerLeg {
	if len(s.httpLegs) > 0 {
		return s.httpLegs[0]
	}
	return nil
}

func (s *Server) httpsLeg() *listenerLeg {
	if len(s.httpsLegs) > 0 {
		return s.httpsLegs[0]
	}
	return nil
}

// setHTTPLeg / setHTTPSLeg replace the live legs with a single leg (test
// fixtures that install a hand-built leg). A nil clears.
func (s *Server) setHTTPLeg(leg *listenerLeg) {
	if leg == nil {
		s.httpLegs = nil
		return
	}
	s.httpLegs = []*listenerLeg{leg}
}

func (s *Server) setHTTPSLeg(leg *listenerLeg) {
	if leg == nil {
		s.httpsLegs = nil
	} else {
		s.httpsLegs = []*listenerLeg{leg}
	}
	s.publishHTTPSCertHostSnapshotLocked()
}

// httpSlot0 / httpsSlot0 expose the first leg's credential slot (test fixtures).
func (s *Server) httpSlot0() *authSlot {
	if len(s.httpSlots) > 0 {
		return s.httpSlots[0]
	}
	return nil
}

func (s *Server) httpsSlot0() *authSlot {
	if len(s.httpsSlots) > 0 {
		return s.httpsSlots[0]
	}
	return nil
}

func (s *Server) setHTTPSlot0(slot *authSlot) { s.setSlot0(&s.httpSlots, slot) }

func (s *Server) setHTTPSSlot0(slot *authSlot) { s.setSlot0(&s.httpsSlots, slot) }

func (s *Server) setSlot0(slots *[]*authSlot, slot *authSlot) {
	if len(*slots) == 0 {
		*slots = []*authSlot{slot}
		return
	}
	(*slots)[0] = slot
}

// authSlot is one listener leg's view of the credential policy (#5561 round 14).
//
// While the leg is LIVE the slot follows the server-wide snapshot: load() reads
// s.auth, so a ReplaceAuth is enforced on that leg's very next request with no
// per-leg bookkeeping.
//
// When the leg is RETIRED the slot is PINNED to what that address was serving at
// the moment of retirement, and from then on it can only tighten. Both the
// request's authentication middleware and its later authorization re-check use
// this slot; otherwise a retained leg could admit a newly published credential
// between the two checks.
type authSlot struct {
	srv *Server
	// bindRequiresAuth is the per-leg #4162 bind classification captured
	// when the leg's handler was built (true on a non-loopback bind). It
	// lets readAuthz recover the leg's effective metrics gate without a
	// second source of truth: gate = bindRequiresAuth || metricsGate().
	// Zero-value (false) is the loopback default, so a directly
	// constructed slot in tests is ungated unless the production
	// leg constructors set it. Set once at build, never mutated.
	bindRequiresAuth bool
	pinned           atomic.Pointer[AuthConfig]
	// isPinned is separate from a nil `pinned` because nil is a MEANINGFUL
	// policy (no authentication at all), not "unset".
	isPinned atomic.Bool
	// pinnedGate is the #16072 metrics gate frozen at retirement; it only
	// ever turns on afterwards (tighten-only, like the credential pin).
	pinnedGate atomic.Bool
}

// newAuthSlot allocates a live (following) slot for a new leg.
func (s *Server) newAuthSlot() *authSlot { return &authSlot{srv: s} }

// load returns the policy this leg must enforce for the request in hand.
// listenerHandler guarantees every middleware has a slot, so there is no nil
// receiver here — and deliberately no nil-receiver fallback, because the only
// plausible one (return nil) is dynamicAuthMiddleware's PASS-THROUGH.
func (a *authSlot) load() *AuthConfig {
	if a.isPinned.Load() {
		return a.pinned.Load()
	}
	return a.srv.auth.Load()
}

// metricsGate reports the #16072 gate this leg enforces: the pinned value
// once retired, otherwise the server-wide intent (which survives a nil
// credential snapshot, so /metrics fails closed rather than reopening).
func (a *authSlot) metricsGate() bool {
	if a.isPinned.Load() {
		return a.pinnedGate.Load()
	}
	return a.srv.metricsGate.Load()
}

// effectiveMetricsGate reports whether this leg's /metrics gate is ON
// (#16727): the #4162 bind requires a credential, or the #16072
// metrics-require-auth opt-in is in force for this leg (pinned value
// once retired, server-wide intent while live), or the leg's live
// credential snapshot carries MetricsRequireAuth. This is the same
// predicate dynamicAuthMiddleware enforces for authentication
// (effectiveMetricsRequireAuth folded with the slot gate), recovered
// here so readAuthz can make the matching login-class decision.
func (a *authSlot) effectiveMetricsGate() bool {
	if a.bindRequiresAuth || a.metricsGate() {
		return true
	}
	if c := a.load(); c != nil && c.MetricsRequireAuth {
		return true
	}
	return false
}

// authForRequest returns the credential policy attached to the request's
// listener. Direct handler tests without a connection context use the live
// snapshot; production HTTP requests carry their per-leg authSlot from accept.
func (s *Server) authForRequest(r *http.Request) *AuthConfig {
	if r != nil {
		if peer, ok := peerIdentityFrom(r.Context()); ok && peer.authSlot != nil {
			return peer.authSlot.load()
		}
	}
	return s.auth.Load()
}

// gateForRequest reports the #16072 gate for this request's leg: the leg
// slot's pinned/following value when the connection context carries one,
// otherwise the server-wide intent. Handler-direct tests (no ConnContext)
// therefore see the same gate production serving sees.
func (s *Server) gateForRequest(r *http.Request, fallback *authSlot) bool {
	if r != nil {
		if peer, ok := peerIdentityFrom(r.Context()); ok && peer.authSlot != nil {
			return peer.authSlot.metricsGate()
		}
	}
	if fallback != nil {
		return fallback.metricsGate()
	}
	return s.metricsGate.Load()
}

// metricsGateForRequest reports the effective /metrics gate for this
// request's leg (#16727): bind classification folded with the #16072
// opt-in and the live snapshot's MetricsRequireAuth. The leg slot rides
// the connection context in production; handler-direct tests (no
// ConnContext) see the server-wide intent folded with the live
// snapshot, which is ungated unless the operator opted in — and
// correctly reports no per-leg bind gate, because no leg accepted
// such a request.
func (s *Server) metricsGateForRequest(r *http.Request) bool {
	if r != nil {
		if peer, ok := peerIdentityFrom(r.Context()); ok && peer.authSlot != nil {
			return peer.authSlot.effectiveMetricsGate()
		}
	}
	if s.metricsGate.Load() {
		return true
	}
	if a := s.auth.Load(); a != nil && a.MetricsRequireAuth {
		return true
	}
	return false
}

func (s *Server) connContextForAuthSlot(slot *authSlot) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		ctx = s.connContext(ctx, c)
		if peer, ok := peerIdentityFrom(ctx); ok {
			peer.authSlot = slot
		}
		return ctx
	}
}

// pin freezes the slot at cur. Ordered so the pinned value is visible before the
// slot stops following: a request racing this sees either the server-wide
// snapshot or cur, and at the pin instant those are the same value.
func (a *authSlot) pin(cur *AuthConfig) {
	a.pinnedGate.Store(a.srv.metricsGate.Load() || (cur != nil && cur.MetricsRequireAuth))
	a.pinned.Store(cur)
	a.isPinned.Store(true)
}

// tighten intersects a PINNED slot with next, so a revocation still reaches a
// listener that is draining while no grant does. A nil next (remove-all-api-auth)
// is NOT applied: that direction removes a requirement, and its justification is
// the #4047/#5127 clamp on the address the COMMITTED config binds — never the
// address this leg is being retired from.
func (a *authSlot) tighten(next *AuthConfig) {
	if next == nil || !a.isPinned.Load() {
		return
	}
	if next.MetricsRequireAuth {
		a.pinnedGate.Store(true)
	}
	a.pinned.Store(AuthForRetainedListener(a.pinned.Load(), next))
}

// listenerHandler wraps the shared pre-auth base with the per-listener Host
// validation guard (#19276) and auth gate for a bind address (#4162/#5866):
// Host validation runs FIRST on every HTTP method (reads and mutations) to
// defeat DNS rebinding before auth, cross-site checks, or loopback peer-UID
// authority are evaluated. Only a literal loopback bind leaves /metrics open
// when auth is configured, unless the live snapshot carries the opt-in
// MetricsRequireAuth gate (#16072). The dynamic middleware reads the leg's own
// slot per request — which follows the live snapshot until the leg is retired —
// so ReplaceAuth needs no rebind.
func (s *Server) listenerHandler(addr string, slot *authSlot) http.Handler {
	return s.listenerHandlerWithTLS(addr, slot, nil)
}

func (s *Server) listenerHandlerWithTLS(addr string, slot *authSlot, legTLS *managementTLSCertificateSlot) http.Handler {
	if slot == nil {
		// Never let a missing slot become a pass-through: substitute a FOLLOWING
		// slot, which is what a live leg has anyway.
		//
		// #6734: this is now UNREACHABLE from any leg — legPlan allocates the
		// slot and hands the same pointer to this handler and to the leg, and
		// serveLegLocked no longer has a slot parameter to substitute for. It
		// is kept as the single fail-closed fallback for a direct
		// listenerHandler caller (tests build handlers this way), and it is
		// safe to keep precisely BECAUSE it is now the only substitution in the
		// package: one substitution cannot diverge from another.
		slot = s.newAuthSlot()
	}
	slot.bindRequiresAuth = !isLoopbackBindAddr(addr)
	return s.hostValidationGuard(addr, slot, legTLS,
		s.dynamicAuthMiddleware(slot.bindRequiresAuth, slot, s.sharedBase))
}

// buildHTTPServer constructs a fresh HTTP *http.Server bound-for addr with the
// per-listener handler (#5866). Used at construction and by a per-leg HTTP
// rebind.
// legPlan is an http.Server together with the authSlot its handler closes
// over (#6734). They are allocated together and travel together, so no caller
// can hand the handler one slot and the leg a different one.
//
// The divergence this makes unrepresentable was latent, not live: every
// production site threaded ONE slot through both layers. But it was reachable
// by construction — listenerHandler substituted a fresh slot for a nil, and
// serveLegLocked substituted again, so a future call site passing nil to both
// would have pinned the leg to slot Y while every request on it was judged by
// slot X. authSlot.pin / tighten would then operate on an object nothing reads
// and a retired listener would keep following the server-wide snapshot —
// exactly the #5561 round-14 defect the pin exists to prevent, silently.
//
// Pairing them is what removes the possibility. serveLegLocked no longer takes
// a slot at all, so there is nothing left for it to substitute; the only
// remaining allocation is the one inside these constructors.
type legPlan struct {
	srv  *http.Server
	slot *authSlot
}

// planHTTPLeg builds the HTTP leg's server and the slot its handler reads.
func (s *Server) planHTTPLeg(addr string) legPlan {
	slot := s.newAuthSlot()
	return legPlan{srv: s.buildHTTPServer(addr, slot), slot: slot}
}

// planHTTPSLeg is planHTTPLeg for the TLS leg; it can fail on cert generation.
func (s *Server) planHTTPSLeg(addr string) (legPlan, error) {
	slot := s.newAuthSlot()
	srv, err := s.buildHTTPSServer(addr, slot)
	if err != nil {
		return legPlan{}, err
	}
	return legPlan{srv: srv, slot: slot}, nil
}

// httpLegPlan / httpsLegPlan re-pair the fields NewServer wrote from one
// legPlan, for Start — which serves the servers built at construction rather
// than planning fresh ones. Callers hold lifeMu.
//
// THEY ADOPT A MISSING SLOT RATHER THAN ASSUMING ONE, and the first draft of
// this comment was wrong about why that is needed. It claimed each pair "has
// exactly ONE writer: the two assignments in NewServer", so a server could
// never exist without its slot. A caller that sets s.httpsServer DIRECTLY
// falsifies that — TestReconcileHTTPSReplacesADeadLeg_6827's fixture does
// exactly that and then calls Start, which produced a nil-slot leg and a nil
// dereference the moment stopLegLocked tried to pin it.
//
// So the slot is allocated here if absent AND STORED BACK. Storing back is the
// whole difference between this and the #6734 defect: the two substitutions
// this issue is about were INDEPENDENT — each allocated a slot the other could
// not see — whereas this one writes the very field it read, so the field, the
// plan and the leg are the same object afterwards and a second call returns it
// unchanged. One self-consistent adoption cannot diverge from itself.
func (s *Server) httpLegPlanAt(i int) legPlan {
	if i < 0 || i >= len(s.httpServers) {
		return legPlan{}
	}
	for len(s.httpSlots) <= i {
		s.httpSlots = append(s.httpSlots, nil)
	}
	if s.httpSlots[i] == nil {
		s.httpSlots[i] = s.newAuthSlot()
	}
	return legPlan{srv: s.httpServers[i], slot: s.httpSlots[i]}
}

func (s *Server) httpsLegPlanAt(i int) legPlan {
	if i < 0 || i >= len(s.httpsServers) {
		return legPlan{}
	}
	for len(s.httpsSlots) <= i {
		s.httpsSlots = append(s.httpsSlots, nil)
	}
	if s.httpsSlots[i] == nil {
		s.httpsSlots[i] = s.newAuthSlot()
	}
	return legPlan{srv: s.httpsServers[i], slot: s.httpsSlots[i]}
}

// httpLegPlan / httpsLegPlan are the first-leg forms, kept for the
// single-address test fixtures that install one template directly.
func (s *Server) httpLegPlan() legPlan { return s.httpLegPlanAt(0) }

func (s *Server) httpsLegPlan() legPlan { return s.httpsLegPlanAt(0) }

func (s *Server) buildHTTPServer(addr string, slot *authSlot) *http.Server {
	// #7011: trackHijackedConns installs the ConnState hook, so a connection a
	// handler hijacks is still closed by this leg's drain. Every leg
	// constructor must wrap, or that leg's hijacked connections outlive its
	// drain silently.
	return trackHijackedConns(&http.Server{
		Addr:              addr,
		Handler:           s.listenerHandler(addr, slot),
		ReadHeaderTimeout: apiReadHeaderTimeout,
		ReadTimeout:       apiReadTimeout,
		IdleTimeout:       apiIdleTimeout,
		MaxHeaderBytes:    apiMaxHeaderBytes,
		// #5561: resolve the peer's identity at ACCEPT and carry it into every
		// request on the connection. Deferring it would let the caller choose
		// the moment of the lookup — and choose to make it fail.
		ConnContext: s.connContextForAuthSlot(slot),
		// WriteTimeout intentionally unset — see the const block above (SSE
		// streams + large scrapes must not be severed).
	})
}

// buildHTTPSServer constructs a fresh HTTPS *http.Server bound-for addr with
// either the configured operator certificate or the durable system-generated
// certificate (#1916 D6). A certificate-resolution failure is returned so the
// caller retains the previous listener, whose shared selector fails closed when
// the requested pair is invalid.
func (s *Server) buildHTTPSServer(addr string, slot *authSlot) (*http.Server, error) {
	s.tlsCertificateMu.Lock()
	cert, err := s.loadManagementTLSCertificateLocked(addr)
	if err != nil {
		s.tlsCertificateMu.Unlock()
		return nil, err
	}
	// #14984 D36-04: install ONLY into this leg's own slot (plus the fallback
	// slot for selector-agnostic readers). The pre-fix code stored into ONE
	// server-shared atomic; both dual-stack legs registered
	// managementTLSGetCertificate on that same atomic, so the second build
	// (IPv6 in daemon order) overwrote the IPv4 family's bind-host SANs.
	legSlot := &managementTLSCertificateSlot{owner: s}
	legSlot.state.Store(cert)
	s.installManagementTLSCertificate(cert)
	srv := trackHijackedConns(&http.Server{
		Addr:              addr,
		Handler:           s.listenerHandlerWithTLS(addr, slot, legSlot),
		ReadHeaderTimeout: apiReadHeaderTimeout,
		ReadTimeout:       apiReadTimeout,
		IdleTimeout:       apiIdleTimeout,
		MaxHeaderBytes:    apiMaxHeaderBytes,
		// #5561: same peer-identity plumbing as the HTTP leg.
		ConnContext: s.connContextForAuthSlot(slot),
		// WriteTimeout intentionally unset — see the const block above.
		TLSConfig: &tls.Config{
			GetCertificate: s.managementTLSGetCertificateFor(legSlot),
			MinVersion:     tls.VersionTLS12,
		},
	})
	RegisterHTTPServerTLSState(srv, legSlot)
	s.tlsCertificateMu.Unlock()
	return srv, nil
}

// Run starts the HTTP (and optionally HTTPS) server and blocks until ctx is
// cancelled or a listener terminates with an error.
//
// #5058: the HTTP and HTTPS listeners form ONE server lifecycle — startup is
// all-or-nothing and any terminal child error tears down every sibling. Both
// listeners are bound synchronously up front (a bind failure on either closes
// whichever already bound and returns before anything serves), then served
// under shared cancellation. On any serve error OR ctx cancellation both
// servers are shut down and both serve goroutines are joined before Run
// returns, so no surviving listener, socket, or goroutine is ever leaked.
// Before this change a bind/serve failure of one listener returned immediately
// and left the other serving forever — an orphaned management socket that the
// daemon wrapper could never reach to shut down.
func (s *Server) Run(ctx context.Context) error {
	httpLn, httpsLn, err := s.bindListeners()
	if err != nil {
		return err
	}
	monitorCtx, cancel := context.WithCancel(ctx)
	s.startManagementTLSCertificateMonitor(monitorCtx)
	s.startRateSampler(monitorCtx)
	defer func() {
		cancel()
		s.tlsMonitorWG.Wait()
		s.rateSamplerWG.Wait()
	}()
	return s.serveBound(ctx, httpLn, httpsLn)
}

func (s *Server) readNICStats(ifname string) nicstats.HWDrops {
	if s != nil && s.nicStatsFn != nil {
		return s.nicStatsFn(ifname)
	}
	return nicstats.Read(ifname)
}

// bindListeners binds the HTTP (and optional HTTPS) listeners SYNCHRONOUSLY, in
// a fixed order (HTTP first), ALL-OR-NOTHING: a bind failure on either closes
// whichever already bound and returns an error, so no orphaned socket is left
// (#5058). It is the make-before-break primitive (#5866) — the caller learns the
// endpoint is bindable before it retires the previous listener. Binds via
// s.listen (Config.ListenFunc, default net.Listen) so a test injects a fake
// factory instead of racing on real ports.
func (s *Server) bindListeners() (httpLn, httpsLn net.Listener, err error) {
	hs := s.httpServer()
	if hs == nil {
		return nil, nil, fmt.Errorf("api: no HTTP listener configured")
	}
	var httpDev, httpsDev string
	var httpIfIndex, httpsIfIndex int
	httpLn, httpDev, httpIfIndex, err = s.listenAddr(hs.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("api: bind HTTP listener %q: %w", hs.Addr, err)
	}
	httpLn = s.boundListener(httpLn)
	if ss := s.httpsServer(); ss != nil {
		httpsLn, httpsDev, httpsIfIndex, err = s.listenAddr(ss.Addr)
		if err != nil {
			// The HTTP listener already bound — close it so a failed startup
			// leaves no orphaned socket behind (#5058).
			httpLn.Close()
			return nil, nil, fmt.Errorf("api: bind HTTPS listener %q: %w", ss.Addr, err)
		}
		httpsLn = s.boundListener(httpsLn)
	}
	// bindListeners commits the scopes only after its all-or-nothing plan
	// succeeds; on an HTTPS bind failure, neither unused socket is a live leg.
	s.lifeMu.Lock()
	s.recordLegDevice(hs.Addr, httpDev, httpIfIndex)
	if ss := s.httpsServer(); ss != nil {
		s.recordLegDevice(ss.Addr, httpsDev, httpsIfIndex)
	}
	s.lifeMu.Unlock()
	return httpLn, httpsLn, nil
}

// Start / Wait / ReconcileHTTP / ReconcileHTTPS (the per-listener make-before-
// break lifecycle) live in listener.go (#5866).

// ReplaceAuth atomically swaps the live authentication snapshot (#5866). A day-2
// web-management commit that enables, tightens, or REVOKES credentials on an
// UNCHANGED bind calls this: the middleware reads the new snapshot on the next
// request, so a revoked credential is rejected immediately — no listener bounce,
// no restart, no window. a==nil disables auth (only reached on a loopback bind;
// the #4047/#5127 clamp forces a non-loopback no-auth bind through a rebuild).
//
// The swap reaches every LIVE leg at once (they read s.auth through their slots)
// and reaches each RETIRING leg only as a TIGHTENING (#5561 round 14). A leg
// that a reconcile replaced is still accepting and serving for the width of its
// drain (whose width is not a fixed bound — see legDrainTimeout), and the
// address it is serving is one the committed config asked
// to leave: a revocation must still land there, a grant must not, and a nil must
// not — the clamp that licenses a nil was evaluated against the address the
// commit BOUND, not the one it retired.
func (s *Server) ReplaceAuth(a *AuthConfig) {
	s.auth.Store(a)
	s.retireMu.Lock()
	defer s.retireMu.Unlock()
	for _, leg := range s.pruneRetiredLocked() {
		leg.slot.tighten(a)
	}
}

// ReplaceMetricsRequireAuth publishes the #16072 loopback /metrics gate
// intent, independent of the credential snapshot: toggling it must survive
// credential filtering (expiry, tolerant load) that leaves Auth nil, so
// /metrics fails closed (401) instead of silently reopening. Live legs
// follow the server-wide flag on the next request; retired legs only ever
// tighten (a gate removal never reaches a draining leg — the caller, the
// management reconciler, publishes a removal only once every live leg is
// named by the committed config, like a credential grant). The flag also
// rides inside AuthConfig for the credential-present path; this method is
// the authority and stamps both.
func (s *Server) ReplaceMetricsRequireAuth(enabled bool) {
	s.metricsGate.Store(enabled)
	if cur := s.auth.Load(); cur != nil && cur.MetricsRequireAuth != enabled {
		next := *cur
		next.MetricsRequireAuth = enabled
		s.ReplaceAuth(&next)
		return
	}
	if enabled {
		// No snapshot to stamp (or already stamped): still tighten retired
		// legs, whose pinned gate must see the addition.
		s.retireMu.Lock()
		defer s.retireMu.Unlock()
		for _, leg := range s.pruneRetiredLocked() {
			leg.slot.pinnedGate.Store(true)
		}
	}
}

// LiveAuth returns the credential snapshot the listeners are currently
// enforcing (#5866). The management reconciler reads it to compute what a
// listener RETAINED by a failed rebind is allowed to keep accepting (#5561
// round 12, AuthForRetainedListener); tests read it to assert what a reconcile
// published. It is the same atomic pointer the middleware reads per request, so
// it never drifts from what is actually enforced.
func (s *Server) LiveAuth() *AuthConfig { return s.auth.Load() }

// MetricsGate reports the live #16072 loopback /metrics gate intent. It is
// independent of LiveAuth: credential filtering can nil the snapshot while
// the gate stays on, in which case /metrics fails closed.
func (s *Server) MetricsGate() bool { return s.metricsGate.Load() }

// HTTPHandlerForTest returns the http.Handler the LIVE HTTP leg is serving, or
// nil when no HTTP leg exists. Test-only, and specifically a CROSS-PACKAGE one
// (#5561 round 16).
//
// LiveAuth reports the SERVER-WIDE snapshot, which is not what a retired leg
// enforces: that leg's handler closes over its own authSlot, pinned at
// retirement and only ever tightened afterwards. A pkg/daemon test that wants to
// assert what the listener a reconcile RETIRED still admits therefore has to
// hold the handler across the reconcile — the leg itself is unexported,
// ReconcileHTTP has already replaced s.httpLeg by the time the reconcile
// returns, and s.retiring holds the old leg only until it finishes draining (any
// later ReplaceAuth prunes it), so reading it afterwards is a race. Taking the
// handler BEFORE the reconcile is deterministic and observes exactly what a
// caller arriving on that still-draining socket would be judged by.
func (s *Server) HTTPHandlerForTest() http.Handler {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	leg := s.httpLeg()
	if leg == nil || leg.srv == nil {
		return nil
	}
	return leg.srv.Handler
}

// HTTPSHandlerForTest returns the http.Handler the LIVE HTTPS leg is serving,
// or nil when no HTTPS leg exists. Like HTTPHandlerForTest, this is a
// cross-package test seam for checking the auth policy pinned to a retiring
// listener.
func (s *Server) HTTPSHandlerForTest() http.Handler {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	leg := s.httpsLeg()
	if leg == nil || leg.srv == nil {
		return nil
	}
	return leg.srv.Handler
}

// HTTPSLegDrainedForTest reports whether the installed HTTPS leg has finished
// its EXIT PATH AND ITS DRAIN — the listener is gone and every connection it
// accepted has been finished or severed, hijacked connections excepted (Go
// excludes those from both Shutdown and Close; see drainLeg). False when no leg is installed.
// Test-only, and specifically a CROSS-PACKAGE precondition helper (#6827 round
// 7).
//
// It does NOT report that the serve goroutine has returned (#6827 round 8). The
// goroutine's defers run LIFO, so `drained` is stored BEFORE `wg.Done`, and a
// caller can observe true inside that window. That is the right granularity for
// a precondition — the drain is what the caller is waiting on — but a test that
// needs the goroutine itself to be gone must use Server.Wait.
//
// It exists because a test that arranges a dead leg needs to know the exit path
// has run, and the obvious way to ask — polling HTTPSServing() until it goes
// false — reads `dead`, which is the flag such a test is usually there to bind.
// A mutation that stops `dead` being stored then hangs the poll until its
// deadline and the cell reds at the SETUP rather than at its own assertion:
// evidence that the precondition is load-bearing, not that the property is
// bound. `drained` is stored unconditionally by the goroutine's defer on every
// exit path, so it answers "has the exit happened" without consulting anything
// under test.
//
// Server.Wait is the better barrier where it applies (it joins deterministically
// rather than polling), but it joins EVERY leg, so a caller whose server also
// has a live HTTP leg — the shape the daemon reconciler always has — cannot use
// it and needs this.
func (s *Server) HTTPSLegDrainedForTest() bool {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	leg := s.httpsLeg()
	return leg != nil && leg.drained.Load()
}

// HTTPSCertForTest returns the served TLS leaf certificate, or nil when the
// server is HTTP-only (#5866). Test-only: lets a cross-package test read the cert
// the LIVE HTTPS leg is serving after a reconcile, to assert that the durable
// self-signed pair is reloaded AS-IS across a rebind (#1916 D6 / #6381) rather
// than re-minted.
func (s *Server) HTTPSCertForTest() *tls.Certificate {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	srv := s.httpsServer()
	if leg := s.httpsLeg(); leg != nil {
		srv = leg.srv
	}
	return s.managementTLSCertificateForServer(srv)
}

// dynamicAuthMiddleware wraps next with the auth snapshot of the LEG that
// accepted the request (#5866; per-leg since #5561 round 14): a live leg's slot
// reads s.auth atomically per request so a ReplaceAuth swap takes effect
// immediately, and a retired leg's slot reads the policy it was pinned to.
// A nil snapshot passes through (no auth) — the loopback clamp guarantees such a
// listener is loopback-only. It enforces its checks through
// throttledAuthCheck with this leg's gate folded in.
func (s *Server) dynamicAuthMiddleware(metricsRequireAuth bool, slot *authSlot, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := slot.load()
		gate := s.gateForRequest(r, slot)
		if a == nil {
			// #16072 fold: the gate intent survives a nil snapshot
			// (credential expiry/filtering, tolerant load). A gated
			// /metrics fails closed here; every other path keeps the
			// nil pass-through the loopback clamp licenses.
			if r.URL.Path == "/metrics" && gate {
				logRESTAPIAuthFailure(r)
				writeAuthChallenge(w)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		authorized, retryAfter := throttledAuthCheck(s.throttle(), *a, effectiveMetricsRequireAuth(*a, metricsRequireAuth) || gate, r)
		if authorized {
			next.ServeHTTP(w, r)
			return
		}
		logRESTAPIAuthFailure(r)
		if retryAfter > 0 {
			writeAuthLockedOut(w, retryAfter)
			return
		}
		writeAuthChallenge(w)
	})
}

// serveBound serves already-bound listeners until ctx is cancelled or a listener
// terminates with an error, then DRAINS both (drainLeg: graceful Shutdown, then
// force-close what the deadline did not finish) and joins both serve goroutines
// before returning (#5058 lifecycle, extracted for the #5866 Start/Run split).
//
// It goes through drainLeg rather than calling Shutdown itself (#6827 round 10).
// It used to hold the exact shape drainLeg exists to fix — a bare Shutdown that
// returns at its deadline and LEAVES an in-flight response streaming — which
// made pkg/api/README.md's package-wide drain invariant false about this
// function and left the shape here for the next reader to copy. This path is
// test-only today (Server.Run has no production caller; the daemon uses
// NewServer + Start), so the change is cheap, but "no caller today" is not a
// reason to ship the defect.
//
// One behavioural consequence worth stating: this path now drains the way the
// rest of the package does, and that shape has NO wall-clock ceiling. The old
// code ran a bare Shutdown on each server under ONE shared 5s context and never
// reached a Close phase at all; each server now gets its own legDrainTimeout
// AND the severing Close behind it. That is not "5s for both" becoming "5s
// each": legDrainTimeout is a POLL deadline, and each phase puts serial
// per-connection closes ahead of any deadline being consulted — inside
// Shutdown, ahead of the poll deadline itself; after it, ahead of nothing at
// all, since http.Server.Close takes no context.
//
// The five seconds is the HTTPS leg's ALONE, not "each server" (#7047).
// s.httpsServer runs through ServeTLS, so each connection is a *tls.Conn whose
// Close sends close_notify under a five-second write deadline of its own; one
// stalled peer costs up to five seconds, then the next, in both of that leg's
// phases. s.httpServer runs through plain Serve, so its c.rwc is a *net.TCPConn
// whose Close sends no TLS alert and carries no such deadline — the HTTP leg is
// unbounded for other reasons (serial closes, no ceiling), but not by this
// five-second one.
//
// Either way the worst case grows with the number of stalled connections and
// has no fixed ceiling; legDrainTimeout's comment is the authority on why, and
// states the two phases separately rather than collapsing them as this summary
// once did. legDrainTimeout is also the knob a test can shorten.
func (s *Server) serveBound(ctx context.Context, httpLn, httpsLn net.Listener) error {
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	hs := s.httpServer()
	ss := s.httpsServer()

	wg.Add(1)
	go func() {
		defer wg.Done()
		slog.Info("HTTP API server listening", "addr", hs.Addr)
		if err := hs.Serve(httpLn); err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	if ss != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slog.Info("HTTPS API server listening", "addr", ss.Addr)
			if err := ss.ServeTLS(httpsLn, "", ""); err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	}

	var shutErr error
	if ss != nil {
		shutErr = drainLeg(ss)
	}
	if err := drainLeg(hs); err != nil && shutErr == nil {
		shutErr = err
	}
	wg.Wait()

	if serveErr != nil {
		return serveErr
	}
	return shutErr
}

// defaultTLSSelfSignedDir is the production location of the durable
// self-signed management pair (#17213). Config.TLSSelfSignedDir overrides
// it at construction; the pair's file names are fixed (cert.pem/key.pem).
// defaultTLSSelfSignedDirMu synchronises reads and test-only mutations so
// stray goroutines cannot data-race under -race (#19102).
var (
	defaultTLSSelfSignedDirMu sync.RWMutex
	defaultTLSSelfSignedDir   = "/etc/xpf/tls"
)

func getDefaultTLSSelfSignedDir() string {
	defaultTLSSelfSignedDirMu.RLock()
	dir := defaultTLSSelfSignedDir
	defaultTLSSelfSignedDirMu.RUnlock()
	return dir
}

// DefaultTLSSelfSignedDirForTesting returns the current default self-signed
// TLS directory used when Config.TLSSelfSignedDir is empty (#19102).
// Test-only; not for production callers.
func DefaultTLSSelfSignedDirForTesting() string {
	return getDefaultTLSSelfSignedDir()
}

// SetDefaultTLSSelfSignedDirForTesting redirects the production self-signed
// directory used when Config.TLSSelfSignedDir is empty, and returns a restore
// function (#19084). For other packages' tests: a pkg/daemon test that starts
// a management server without TLSSelfSignedDir minted cert.pem/key.pem into
// the host's /etc/xpf/tls when run as real root.
//
// Contract (#19102):
//   - Test-only; MUST NOT be called from production code.
//   - Call ONLY from TestMain or before any Server construction / concurrent
//     readers start, and invoke the returned restore closure only after all
//     servers have stopped. Never call concurrently from parallel tests
//     (mutating the package global affects every NewServer with an empty
//     Config.TLSSelfSignedDir; individual tests should inject per-instance
//     Config.TLSSelfSignedDir instead).
//   - Access is synchronised under defaultTLSSelfSignedDirMu so stray readers
//     cannot data-race under -race, but callers must still honour the
//     before-use / non-concurrent contract.
func SetDefaultTLSSelfSignedDirForTesting(dir string) func() {
	defaultTLSSelfSignedDirMu.Lock()
	orig := defaultTLSSelfSignedDir
	defaultTLSSelfSignedDir = dir
	defaultTLSSelfSignedDirMu.Unlock()
	return func() {
		defaultTLSSelfSignedDirMu.Lock()
		defaultTLSSelfSignedDir = orig
		defaultTLSSelfSignedDirMu.Unlock()
	}
}

// TLS persistence test seams (#1916 injected-failure tests). Production
// code must never mutate these. tlsHostname is the SAN-source seam (#5719):
// tests drive the non-ASCII / IP-shaped hostname branches deterministically
// without mutating the machine's real hostname.
// tlsChmod is the #16060 key-permission repair seam: failure-injection
// tests substitute it to prove a failed repair degrades loudly instead
// of silently serving.
var (
	tlsMkdirAllDurable  = fsatomic.MkdirAllDurable
	tlsRemove           = os.Remove
	tlsSyncDir          = fsatomic.SyncDir
	tlsWriteFileDurable = fsatomic.WriteFileDurable
	tlsHostname         = os.Hostname
	tlsChmod            = func(f *os.File, mode os.FileMode) error { return f.Chmod(mode) }
)

// isDNSSANSafeHostname reports whether h is safe to place in a certificate DNS
// SAN. It must be non-empty, contain only ASCII letters, digits, hyphen, and
// dot (the characters x509 can encode as an IA5String and that make a
// well-formed DNS name), and not be an IP literal (an IP-shaped hostname
// belongs in IPAddresses, not DNSNames). A hostname that fails this check is
// dropped from the SAN set rather than fed to x509.CreateCertificate, which
// HARD-FAILS on a non-ASCII DNS name and — under the #5058 all-or-nothing
// management-server lifecycle — would abort cert generation and tear down the
// entire HTTP+HTTPS server.
func isDNSSANSafeHostname(h string) bool {
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil {
		return false // IP literal → belongs in IPAddresses
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return false
		}
	}
	return true
}

// generateSelfSignedCert creates or loads a self-signed TLS certificate
// using the production self-signed directory. See generateSelfSignedCertAt.
func generateSelfSignedCert(bindHost string) (tls.Certificate, error) {
	cert, _, err := generateSelfSignedCertWithStatus(bindHost)
	return cert, err
}

func generateSelfSignedCertWithStatus(bindHost string) (tls.Certificate, *x509.Certificate, error) {
	dir := getDefaultTLSSelfSignedDir()
	return generateSelfSignedCertAtWithStatus(dir, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), bindHost)
}

// generateSelfSignedCertAtWithStatusHosts is generateSelfSignedCertAtWithStatus
// for the FULL configured bind-host set (#14984 D36-04): the minted (or
// loaded-and-diagnosed) pair is built with every host in bindHosts unioned
// into the SANs, not just the leg whose build caller passed one host.
func generateSelfSignedCertAtWithStatusHosts(dir, certPath, keyPath string, bindHosts []string) (tls.Certificate, *x509.Certificate, error) {
	return generateSelfSignedCertAtWithStatusMulti(dir, certPath, keyPath, bindHosts)
}

// ipSANsContain reports whether ip is already present in sans. net.IP.Equal
// normalizes the 4-byte / 16-byte-mapped forms so a v4 SAN never duplicates.
func ipSANsContain(sans []net.IP, ip net.IP) bool {
	for _, s := range sans {
		if s.Equal(ip) {
			return true
		}
	}
	return false
}

// dnsSANsContain reports whether name is already present in names. DNS names
// are case-insensitive (RFC 4343), so a comparison uses strings.EqualFold —
// "MGMT.example.com" and "mgmt.example.com" name the same host and must not be
// double-encoded as distinct SANs.
func dnsSANsContain(names []string, name string) bool {
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// bindHostWarnable reports whether bindHost is a concrete management host worth
// warning about when a loaded on-disk cert does not cover it. An empty host, a
// wildcard bind (0.0.0.0/::), a loopback host, or "localhost" is NOT warnable:
// the durable cert always carries the loopback SANs, and a wildcard bind names
// no single host. Only a non-loopback, non-unspecified management bind can be
// left uncovered by an older cert.
func bindHostWarnable(bindHost string) bool {
	if bindHost == "" || bindHost == "localhost" {
		return false
	}
	if ip := net.ParseIP(bindHost); ip != nil {
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	return true
}

// bindIsLoopbackOnly reports whether the HTTPS management listener can be
// reached ONLY from this host, so no REMOTE client exists to verify anything by
// host name (#7039).
//
// NOT `!bindHostWarnable(bindHost)`. That is the obvious drop-in and it is
// wrong, because the two functions answer different questions and disagree on
// the most remote-reachable bind there is:
//
//	bindHost        bindHostWarnable   bindIsLoopbackOnly
//	""              false              false
//	"localhost"     false              TRUE
//	"127.0.0.1"     false              TRUE
//	"::1"           false              TRUE
//	"0.0.0.0"       false              false   <-- reachable from everywhere
//	"::"            false              false   <-- reachable from everywhere
//	"10.0.0.1"      TRUE               false
//
// `bindHostWarnable` asks "is there a single concrete host here worth warning
// about if the cert misses it" — a WILDCARD bind answers no, because it names no
// one host, not because it is unreachable. Suppressing the host-name diagnostic
// on `!bindHostWarnable` would therefore silence it on `0.0.0.0`, where remote
// clients certainly do exist and the host name certainly is an access identity.
// That is over-suppression of exactly the case the diagnostic is FOR.
// `TestLoopbackOnlyIsNotTheComplementOfBindHostWarnable_7039` pins the divergence.
//
// An empty bindHost is NOT treated as loopback, and the reason is stronger than
// "suppressing on unknown state fails the wrong way". `":8443"` — the bare-port
// form, an ordinary way to spell a listener on every interface — splits to an
// EMPTY host, so `""` most often means WILDCARD rather than unparseable. This
// module's own README already records that reading for the bind-host half:
// "wildcard (`:8443` → empty) / non-encodable bind host is skipped". Treating
// `""` as loopback would therefore suppress the diagnostic on a maximally
// reachable listener — the same error as the `!bindHostWarnable` drop-in,
// reached from a different direction.
// `TestWarnStaleMgmtCertForHostName_6827/wildcard_bind_host_still_diagnoses_the_name`
// binds that shape; it uses exactly a `":8443"` listener.
func bindIsLoopbackOnly(bindHost string) bool {
	if strings.EqualFold(bindHost, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(bindHost); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// hostnameSANWarnable reports whether the CURRENT kernel host name is an
// identity worth warning about when a loaded on-disk cert does not cover it.
//
// It layers one extra condition on bindHostWarnable: the host name must be one
// a re-mint COULD actually put in the SANs. generateSelfSignedCertAt
// deliberately DROPS a non-ASCII / malformed host name from DNSNames rather
// than hard-failing x509.CreateCertificate (see isDNSSANSafeHostname), so such
// a name is uncoverable BY DESIGN — warning about it every reload would be
// permanent noise advising a re-mint that cannot fix anything. An IP-literal
// host name is warnable because it lands in IPAddresses.
func hostnameSANWarnable(h string) bool {
	if !bindHostWarnable(h) {
		return false
	}
	if net.ParseIP(h) != nil {
		return true // IP-literal host name → IPAddresses SAN
	}
	return isDNSSANSafeHostname(h)
}

// certCoversHost reports whether leaf's SANs cover host under the SAME strict
// hostname check a remote TLS client applies: an IP-literal host must appear in
// the cert's IPAddresses SANs, any other host in its DNSNames SANs (a CN-only
// or SAN-mismatched cert is not covered). x509.Certificate.VerifyHostname
// implements exactly that classification, so a false result means a client
// verifying the connection by host will reject the served cert.
func certCoversHost(leaf *x509.Certificate, host string) bool {
	return leaf.VerifyHostname(host) == nil
}

// certHasNoSANs reports whether leaf carries NO subjectAltName usable for
// hostname verification — neither a DNS name nor an IP address. Such a
// certificate covers NOTHING: every modern client (Go since 1.15, browsers,
// curl) refuses to fall back to the legacy CommonName, so BOTH
// `https://localhost` and `https://127.0.0.1` fail against a CN-only cert.
//
// The per-identity checks below cannot see this: their warnable predicates gate
// out loopback and "localhost" on the assumption that the durable cert always
// carries the loopback SANs. That assumption holds for a cert THIS mint path
// produced, but the load path accepts whatever is on disk — a pair persisted by
// an older build, or placed by an operator, can have no SAN extension at all,
// and then the whole diagnostic goes silent on the most broken cert possible
// (#6827). Other SAN forms (email, URI) are irrelevant here: VerifyHostname
// consults only DNSNames and IPAddresses.
func certHasNoSANs(leaf *x509.Certificate) bool {
	return len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0
}

// hostNameEvidence tells the host-name diagnostic HOW the caller learned the
// kernel host name, which decides how much benefit of the doubt that name gets
// as a management ACCESS identity (#6827).
type hostNameEvidence int

const (
	// hostNameInferred — a certificate (re)load read the kernel host name off
	// the running system (boot, or an HTTPS enable/rebind). Nothing there proves
	// an operator ever connects by that name, so hostNameLikelyAccessIdentity's
	// heuristic applies.
	hostNameInferred hostNameEvidence = iota
	// hostNameOperatorSet — the operator's own `set system host-name` commit
	// JUST moved the kernel host name (Daemon.applyHostname →
	// Server.WarnStaleMgmtCertForHostName). The name is the identity they
	// deliberately chose for this device, reported at the moment they chose it,
	// so it is diagnosed unconditionally: this is the one call site where "is
	// this an access identity?" has a real answer rather than a heuristic.
	hostNameOperatorSet
)

// hostNameLikelyAccessIdentity reports whether the kernel host name is PLAUSIBLY
// a management access identity, judged from the SANs the loaded cert already
// carries. It exists so the diagnostic stops crying wolf (#6827): a box named
// `fw` whose cert covers `mgmt.example.com` and its management IP is reachable
// and strictly verifiable at every URL actually in use, and telling that
// operator to re-mint churns remote clients' TOFU pins to fix nothing. A
// diagnostic that fires on a healthy box gets muted, and the true positive dies
// with it.
//
// THE RULE, and why the cert's own SANs are the best evidence available: this
// package's mint path is the ONLY thing that puts a bare, UNQUALIFIED name into
// a generated cert, and what it puts there is the kernel host name of the day
// (the bind host is the other source, and a management bind is an address or a
// domain-qualified name). So the qualification SHAPE of the cert's DNS SANs
// tells us which naming scheme this device's TLS identity follows:
//
//   - an unqualified DNS SAN (`old-fw`) next to an unqualified kernel host name
//     means the TLS identity IS the kernel name, and it has drifted — diagnose;
//   - a qualified DNS SAN (`mgmt.example.com`) next to an unqualified kernel
//     host name means the TLS identity is domain-scoped and INDEPENDENT of the
//     short kernel name, which was therefore never an access identity — silent;
//   - a cert with no non-loopback DNS SAN at all was never minted for name-based
//     access — silent.
//
// An IP-literal kernel host name is judged the same way against IP SANs:
// address-based access is evidenced by a non-loopback IP SAN.
//
// The heuristic is deliberately NOT applied to hostNameOperatorSet. It is a
// heuristic precisely because a cert load has no way to know what an operator
// types; a rename does know, and it is also the one moment the operator is
// watching the commit output.
//
// KNOWN RESIDUAL, weighed and accepted rather than missed. A rename that also
// CHANGES the naming shape (`old-fw` → `newfw.example.com`, or the reverse) is
// diagnosed at the commit — the rename path skips this function — but never on
// a later boot, because from then on the load path sees a shape mismatch and
// stays quiet. Two states reach that boot with no commit-time diagnosis behind
// them, and only the first is about old boxes:
//
//   - a box ALREADY drifted before this diagnostic shipped never had a commit
//     to catch it;
//   - on a box RUNNING this build, the commit's diagnosis is a PROCESS-LOCAL
//     debt (Daemon.staleCertPending, pkg/daemon), and a restart discards
//     whatever is still owed. A cross-shape rename reaches that restart
//     undelivered whenever no delivery between the rename and the shutdown
//     found a served certificate. The ways in are more than the obvious one and
//     worth naming, because each is an ordinary configuration rather than a
//     fault: HTTPS disabled; its bind failed; the HTTPS serve loop terminated
//     and no later commit rebuilt it (the rebuild itself is #6827 round 6 — the
//     dead leg used to be unrecoverable, so this was permanent rather than
//     merely pending); the API disabled entirely (--api-addr empty, so there is
//     no reconciler to deliver through); the boot HTTP start failed; the kernel
//     name could not be read at any delivery; or startup aborted on a signal
//     (#5807) after the phase-4 config apply but before the management server
//     was built. Enabling `web-management https` after the restart then reaches
//     only the load path, which declines the shape.
//
// So the gap needs a rename that crossed the qualified/unqualified boundary AND
// either pre-dating drift or a debt that did not survive a restart. It is the
// rename path, not this function, that catches the ordinary case, and
// shape-PRESERVING drift — unqualified → unqualified, including the worked
// `old-fw` → `new-fw` — is still caught on every boot by this one.
//
// Closing either half costs the same mechanism and is declined for the same
// reason: a boot-after-upgrade sweep needs upgrade-scoped persistent state (a
// marker file or version stamp), and a debt that outlives a restart needs the
// pending flag persisted plus an invalidation story for a name that changed
// again while the daemon was down. Both then fire on exactly the boxes where
// this function cannot tell whether the name is in use, reintroducing the false
// positive at the least convenient moment. Not worth the mechanism; recorded
// here so the next reader knows the choice was made deliberately.
func hostNameLikelyAccessIdentity(leaf *x509.Certificate, hostName string) bool {
	if net.ParseIP(hostName) != nil {
		for _, ip := range leaf.IPAddresses {
			if !ip.IsLoopback() && !ip.IsUnspecified() {
				return true
			}
		}
		return false
	}
	qualified := strings.Contains(hostName, ".")
	for _, n := range leaf.DNSNames {
		if strings.EqualFold(n, "localhost") {
			continue // always minted; carries no evidence either way
		}
		if strings.Contains(n, ".") == qualified {
			return true
		}
	}
	return false
}

// warnStaleLoadedCert emits a diagnostic for every management identity the
// LOADED durable cert fails to cover. The cert is served AS-IS (#1916 D6: a
// re-mint would churn remote clients' TOFU pins), so this is the ONLY signal an
// operator gets that strict remote verification will fail (#5719 C001).
//
// TWO identities are baked into the cert at first generation and BOTH can go
// stale independently:
//
//   - the HTTPS listener bind host — stale after an A→B `web-management https
//     interface` rebind;
//   - the kernel host name — stale after `set system host-name`, which the
//     durable cert does NOT re-mint for. Before this check that half was
//     entirely SILENT: an operator connecting by the new host name got a bare
//     "certificate is not valid for any names" with nothing in the log, even
//     though the bind host was still covered so the bind-host warning never
//     fired.
//
// The leaf is parsed ONCE and every check shares it. A parse failure or an empty
// chain is not reported here — the caller still serves the pair it loaded, and
// this function's contract is diagnostics only, never a serving decision.
//
// This is only ONE of the two entry points. A `set system host-name` commit does
// NOT reload the certificate (the HTTPS leg rebinds only on a TLS/bind change),
// so the rename half of the diagnostic reaches the operator through
// Server.WarnStaleMgmtCertForHostName instead (#6827).
func warnStaleLoadedCert(cert tls.Certificate, bindHost string) {
	if len(cert.Certificate) == 0 {
		return
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return
	}
	hostName, _ := tlsHostname()
	if warnCertNoSANs(leaf, bindHost, hostName) {
		return
	}
	warnStaleBindHost(leaf, bindHost)
	warnStaleHostName(leaf, hostName, bindHost, hostNameInferred)
}

// warnCertNoSANs emits the terminal "this certificate covers nothing"
// diagnostic and reports whether it fired. It is terminal by design: when the
// leaf has no SANs at all, the per-identity warnings below would each report
// "does not cover X" for a cert that covers no X whatsoever, which buries the
// actual finding under a list of symptoms.
func warnCertNoSANs(leaf *x509.Certificate, bindHost, hostName string) bool {
	if !certHasNoSANs(leaf) {
		return false
	}
	slog.Warn("loaded management TLS cert carries NO subjectAltName, so it covers NOTHING — every modern client rejects it for every host name and address (CommonName is not consulted) — remove /etc/xpf/tls to re-mint",
		"cert_common_name", leaf.Subject.CommonName,
		"bind_host", bindHost,
		"host_name", hostName)
	return true
}

// warnStaleBindHost warns when the loaded cert does not cover the HTTPS
// listener's own bind host. The bind host needs no plausibility test: the
// operator configured the listener to answer there, so it is an access identity
// by construction.
func warnStaleBindHost(leaf *x509.Certificate, bindHost string) {
	if !bindHostWarnable(bindHost) || certCoversHost(leaf, bindHost) {
		return
	}
	slog.Warn("loaded management TLS cert does not cover bind host; remote clients verifying by it will fail — remove /etc/xpf/tls to re-mint",
		"bind_host", bindHost,
		"cert_dns_sans", leaf.DNSNames,
		"cert_ip_sans", leaf.IPAddresses)
}

// warnStaleHostName warns when the loaded cert does not cover the kernel host
// name. Unlike the bind host, the kernel name is only SOMETIMES an access
// identity, so ev + hostNameLikelyAccessIdentity gate it (#6827) and the message
// is conditional rather than a bare instruction to re-mint: the SANs it prints
// are exactly the identities the cert DOES cover, so an operator who reaches the
// box by one of those can dismiss it in a single read.
func warnStaleHostName(leaf *x509.Certificate, hostName, bindHost string, ev hostNameEvidence) {
	if !hostnameSANWarnable(hostName) || hostName == bindHost {
		return // uncoverable by any re-mint, or already reported as the bind host
	}
	// #7039: a loopback-only listener has no remote client, so nothing can
	// verify by host name and a re-mint would fix nothing. The bind-host half of
	// this same diagnostic already declines here — bindHostWarnable("127.0.0.1")
	// is false — and the host-name half had no equivalent gate, so every
	// `set system host-name` on a loopback-bound management plane warned about
	// clients that cannot exist. That is the failure mode
	// hostNameLikelyAccessIdentity's own doc block exists to prevent: a
	// diagnostic that fires on a healthy box gets muted, and the true positive
	// dies with it.
	//
	// Placed BEFORE the evidence gate on purpose. This is a property of the
	// BIND, not of the name, so it composes with hostNameOperatorSet rather than
	// contradicting it: an operator who deliberately renames a loopback-only
	// device still has no remote client to break.
	if bindIsLoopbackOnly(bindHost) {
		return
	}
	if ev == hostNameInferred && !hostNameLikelyAccessIdentity(leaf, hostName) {
		return
	}
	if certCoversHost(leaf, hostName) {
		return
	}
	slog.Warn("loaded management TLS cert does not cover the current host-name; clients verifying by host-name will fail — if this device is reached by host-name, remove /etc/xpf/tls to re-mint (the SANs below are the identities it does cover)",
		"host_name", hostName,
		"cert_dns_sans", leaf.DNSNames,
		"cert_ip_sans", leaf.IPAddresses)
}

// WarnStaleMgmtCertForHostName re-runs the stale-certificate diagnostic against
// the certificate the LIVE HTTPS leg is serving, for an EXPLICITLY supplied
// kernel host name (#6827).
//
// A `set system host-name` commit reaches it through the daemon, but NOT
// synchronously: Daemon.applyHostname records a debt and the daemon's delivery
// path (renameHostNotingStaleMgmtCert → deliverStaleMgmtCertDiagnosis) makes the
// call — at the rename when a certificate is already being served, and
// otherwise at whichever later retry point first finds one. The name it passes
// is read from the kernel at that moment, so this function is handed a live
// identity rather than one captured at commit time.
//
// It exists because the load-path diagnostic could never see a rename. Two
// independent reasons, and a fix for either alone is not enough:
//
//  1. REACHABILITY. warnStaleLoadedCert runs only while a certificate is being
//     loaded, and the HTTPS leg is rebuilt only when the TLS flag or the HTTPS
//     bind address changes (managementReconciler.reconcileTo). A plain
//     `set system host-name new-fw` on an unchanged bind reloads nothing, so the
//     appliance stayed silent until the next restart or HTTPS rebind — the exact
//     case the host-name check was written for.
//  2. ORDERING. The management reconcile runs EARLY in applyConfigLocked (before
//     the dataplane apply, so a credential revocation lands even on an aborting
//     commit) while the kernel host name is set late, in the apply tail. So even
//     a commit that DID change the HTTPS bind would have diagnosed the OLD
//     kernel name. Taking the name as a PARAMETER moves the read out of this
//     function, which has no idea where in an apply it is running, and into the
//     daemon, which does: it reads the kernel only after Sethostname has
//     returned, and a delivery whose rename has since been superseded abandons
//     before it gets here (pkg/daemon deliverStaleMgmtCertDiagnosis).
//
// It returns whether it actually reached a certificate — false means no live
// HTTPS leg was serving, so the question could not be answered and the CALLER
// still owes the diagnosis (#6827). Returning false is NOT "nothing was wrong":
// the durable certificate on disk outlives the listener, so a host name that
// went stale while HTTPS was down is still stale when HTTPS comes back.
//
// It deliberately reads the LIVE leg only, never the s.httpsServer construction
// template, which survives a TLS disable and would otherwise produce warnings
// about a certificate nobody serves.
//
// "Live" is listenerLeg.serving(), not a non-nil pointer (#6827). A leg whose
// serve loop exited unexpectedly stays INSTALLED in s.httpsLeg with only its
// `dead` flag set, and a leg retiring under a requested shutdown is still
// installed while it drains — diagnosing either would report a certificate that
// no socket is presenting, which is the same false positive the construction
// template was rejected for.
func (s *Server) WarnStaleMgmtCertForHostName(hostName string) bool {
	s.lifeMu.Lock()
	var srv *http.Server
	if leg := s.httpsLeg(); leg.serving() {
		srv = leg.srv
	}
	s.lifeMu.Unlock()
	if srv == nil || srv.TLSConfig == nil {
		return false
	}
	certPtr := s.managementTLSCertificateForServer(srv)
	if certPtr == nil || len(certPtr.Certificate) == 0 {
		return false
	}
	cert := *certPtr
	leaf := cert.Leaf
	var err error
	if leaf == nil {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
	}
	if err != nil {
		// A live leg is serving a certificate we cannot parse. The question WAS
		// reached; re-parsing it later will fail identically, so report it
		// answered rather than making the caller retry forever.
		return true
	}
	bindHost := ""
	if h, _, err := net.SplitHostPort(srv.Addr); err == nil {
		bindHost = h
	}
	if warnCertNoSANs(leaf, bindHost, hostName) {
		return true
	}
	// Only the host name is diagnosed here: the bind host did not change, so a
	// stale one was already reported when the leg last bound, and repeating it on
	// every rename is noise.
	warnStaleHostName(leaf, hostName, bindHost, hostNameOperatorSet)
	return true
}

// generateSelfSignedCertAt creates or loads a self-signed TLS certificate
// at the given paths.
//
// If a usable cert/key pair already exists on disk it is loaded and
// returned. Otherwise a new ECDSA P-256 certificate is generated and
// persisted (both cert and key are DurableState per #1916 D6: the HTTPS
// API can bind a non-loopback `web-management https interface` address,
// so cert churn after a power-cut loss would break remote clients' TOFU
// pins — the cert must survive power loss).
//
// Persistence follows the #1916 D5 STRICT sequence so a crash can never
// leave a MISMATCHED cert/key pair on disk:
//  1. MkdirAllDurable(dir).
//  2. Strict-remove any stale cert AND key (ignore ONLY os.IsNotExist;
//     ANY other remove error OR a SyncDir error aborts the write — the
//     {neither} start state is proven, not assumed), then SyncDir.
//  3. WriteFileDurable(key, 0600).
//  4. WriteFileDurable(cert, 0644).
//
// On ANY persistence error (steps 1-4) the function logs and returns the
// in-memory generated pair with a NIL error: the cert is usable this boot,
// only the disk write failed, so HTTPS still installs (the caller binds
// httpsServer on the nil-error path). A non-nil error is returned ONLY for
// a true generation failure (no usable cert at all).
func generateSelfSignedCertAt(dir, certPath, keyPath, bindHost string) (tls.Certificate, error) {
	cert, _, err := generateSelfSignedCertAtWithStatus(dir, certPath, keyPath, bindHost)
	return cert, err
}

func generateSelfSignedCertAtWithStatus(dir, certPath, keyPath, bindHost string) (tls.Certificate, *x509.Certificate, error) {
	return generateSelfSignedCertAtWithStatusMulti(dir, certPath, keyPath, []string{bindHost})
}

func generateSelfSignedCertAtWithStatusMulti(dir, certPath, keyPath string, bindHosts []string) (tls.Certificate, *x509.Certificate, error) {
	var invalidLoadedLeaf *x509.Certificate
	// #16060 K3: assert-on-use for the GENERATED pair. Mint guarantees
	// key 0600 / dir 0700, but a pre-existing loose pair (loosened dir or
	// key, restored backup, operator chmod) was previously loaded and
	// served as-is forever. Tighten-or-refuse here, before any load:
	// a repair failure must not silently serve the loose key, and mint
	// (which strict-removes and rewrites the pair) is not a safe
	// fallback for a path whose shape/permissions could not be verified
	// (e.g. a symlinked key). Custom pairs never reach this function.
	if err := assertGeneratedTLSKeyPerms(dir, keyPath); err != nil {
		return tls.Certificate{}, nil, err
	}
	// Load a usable pair as-is unless its leaf is outside its validity dates.
	// Expiry/not-yet-valid is the one #1916 D6 durability exception: keeping
	// serving it is never preferable to rotating the self-signed trust anchor.
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		cert, leaf, chain, leafErr := managementTLSCertificateChain(cert)
		if leafErr == nil {
			if validityErr := managementTLSCertificatePreflightError(chain, time.Now()); validityErr == nil {
				// SAN coverage remains diagnostic only; a rebind still does not
				// churn a valid durable cert.
				for _, bh := range bindHosts {
					warnStaleLoadedCert(cert, bh)
				}
				return cert, nil, nil
			}
			invalidLoadedLeaf = leaf
		}
	}

	// Generate new ECDSA key + self-signed cert (true generation failures
	// below return a non-nil error: there is no usable cert at all).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, invalidLoadedLeaf, err
	}

	hostname, _ := tlsHostname()
	cn := hostname
	if cn == "" {
		cn = "xpf"
	}

	// Subject Alternative Names. A cert that carries only a CommonName and no
	// SANs is rejected for hostname verification by every modern TLS client
	// (Go's own client since 1.15, browsers, curl) — "x509: certificate is
	// not valid for any names". Always include the loopback names/addresses:
	// the HTTPS API binds loopback (127.0.0.1/::1) by default and these can
	// never fail to encode (codex-review-182 C-API TLS hygiene). This covers
	// a loopback-bound API and local hostname/localhost verification; the
	// configured management-interface bind IP is added below from bindHost so
	// remote verification by management IP also succeeds (#5719 C001 residual).
	dnsNames := []string{"localhost"}
	ipSANs := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}

	// Add the kernel hostname as a SAN only when it is safe to encode. A valid
	// ASCII DNS hostname goes in DNSNames; an IP-literal hostname goes in
	// IPAddresses (a DNS SAN of an IP never verifies as an IP). A non-ASCII or
	// otherwise malformed hostname is DROPPED, not appended: x509.Create-
	// Certificate marshals DNSNames as an IA5String and HARD-FAILS on a
	// non-ASCII name (e.g. a "café" kernel hostname). Under the #5058 all-or-
	// nothing management-server lifecycle that abort would tear down the whole
	// HTTP+HTTPS server, so degrade to loopback-only SANs instead of failing
	// cert generation.
	if ip := net.ParseIP(hostname); ip != nil {
		if !ip.IsLoopback() { // loopback IPs already present above
			ipSANs = append(ipSANs, ip)
		}
	} else if hostname != "localhost" && isDNSSANSafeHostname(hostname) {
		dnsNames = append(dnsNames, hostname)
	}

	// Thread the HTTPS listener's bind host into the SANs so a non-loopback
	// management bind (e.g. `web-management https interface 10.0.0.1`) verifies
	// under strict hostname checking from a remote client (#5719 C001 residual).
	// An IP-literal bind host goes in IPAddresses; a DNS-safe hostname goes in
	// DNSNames. A loopback, unspecified (0.0.0.0/::), empty, or non-encodable
	// bind host is skipped (loopback SANs are already present, and a wildcard
	// bind names no single host); a value already added above is coalesced.
	// Like the hostname path this can only ADD an encodable SAN, so it never
	// aborts generation under the #5058 all-or-nothing management lifecycle.
	//
	// The bind IP is baked at FIRST generation only: the cert is durable
	// (#1916 D6) and deliberately NOT re-minted when the bind address later
	// changes — auto-regenerating would churn remote clients' TOFU pins. That
	// re-mint-on-change concern is a separate tracked #5719 C001 residual.
	// #14984 D36-04: every configured dual-stack bind host is unioned into
	// the minted SANs (a single-host spelling unions its one entry).
	for _, bh := range bindHosts {
		if bh == "" {
			continue
		}
		if ip := net.ParseIP(bh); ip != nil {
			if !ip.IsLoopback() && !ip.IsUnspecified() && !ipSANsContain(ipSANs, ip) {
				ipSANs = append(ipSANs, ip)
			}
		} else if bh != "localhost" && isDNSSANSafeHostname(bh) && !dnsSANsContain(dnsNames, bh) {
			dnsNames = append(dnsNames, bh)
		}
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"xpf"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipSANs,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, invalidLoadedLeaf, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, invalidLoadedLeaf, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	inMemory, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, invalidLoadedLeaf, err
	}

	// From here, any failure is a PERSISTENCE failure: log it and return
	// the usable in-memory pair with a nil error so HTTPS still installs.
	if err := persistSelfSignedCert(dir, certPath, keyPath, certPEM, keyPEM); err != nil {
		slog.Error("failed to persist self-signed TLS certificate; serving in-memory cert this boot (will regenerate next boot)",
			"dir", dir, "err", err)
	}
	return inMemory, invalidLoadedLeaf, nil
}

// persistSelfSignedCert implements the #1916 D5 STRICT write sequence. Any
// returned error means the disk state is clean: either the directory could
// not be created, a strict-remove could not establish a provable {neither}
// start state (so no new write was attempted), a SyncDir failed to make the
// removes durable, or a durable write itself failed — in every case no
// mismatched pair is left visible on disk.
func persistSelfSignedCert(dir, certPath, keyPath string, certPEM, keyPEM []byte) error {
	if err := tlsMkdirAllDurable(dir, 0700); err != nil {
		return err
	}
	// Strict-remove the stale pair so the start state is provably {neither}.
	// Ignore ONLY os.IsNotExist; any other remove error aborts (do NOT
	// write) so we never leave a stale cert beside a fresh key.
	if err := tlsRemove(certPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := tlsRemove(keyPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	// Make the unlinks durable before writing the new pair; a SyncDir
	// failure also aborts (the {neither} start is not proven).
	if err := tlsSyncDir(dir); err != nil {
		return err
	}
	// Ordered durable writes: key first (DurableState 0600), then cert
	// (DurableState 0644). The only crash-visible states are {neither},
	// {key-only}, {both-matching}; LoadX509KeyPair rejects {key-only}.
	if err := tlsWriteFileDurable(keyPath, keyPEM, 0600); err != nil {
		return err
	}
	if err := tlsWriteFileDurable(certPath, certPEM, 0644); err != nil {
		return err
	}
	return nil
}

// assertGeneratedTLSKeyPerms re-asserts the mint-time permission invariant
// on the GENERATED management pair before it is loaded and served (#16060
// K3). Mint writes the key 0600 under a 0700 directory, but the load path
// previously served a pre-existing pair as-is forever: a loosened
// directory or key (restored backup, operator chmod) was silently loaded,
// so the mint-time invariant gave false assurance.
//
// The repair is tighten-only and descriptor-bound, following the
// configstore discipline (#9897/#9898): the key is opened O_NOFOLLOW and
// fchmod'd on the pinned descriptor, so a symlinked key is refused rather
// than followed to chmod an arbitrary target, and a non-regular key is
// refused outright. A missing key is a no-op — the caller's
// LoadX509KeyPair then fails and mint proceeds. Any other failure (open,
// stat, chmod) is returned: the caller must loudly refuse rather than
// serve a generated key whose permissions could not be verified/repaired.
// Only group/other bits are judged; owner bits are never loosened (0600
// or stricter, e.g. 0400, is left untouched).
//
// The directory is asserted the same way when it exists, judged from
// Lstat: any mode with no group/other read/write (0700, 0500, 0111,
// 0000) is strict enough and left untouched — an execute-only directory
// needs no owner-read to be accepted — while a loose one is tightened
// to 0700 or refused. Operator-supplied (custom) pairs NEVER take
// this path: their files are the operator's to permission, and chmodding
// them indiscriminately could fight their provisioning (issue #16060).
func assertGeneratedTLSKeyPerms(dir, keyPath string) error {
	if dir != "" {
		if err := tightenTLSPathPerms(dir, 0o700, true); err != nil {
			return err
		}
	}
	return tightenTLSPathPerms(keyPath, 0o600, false)
}

// tightenTLSPathPerms tightens the generated KEY to at most want when its
// current mode grants any access beyond want. Directories take
// tightenTLSDirPerms instead: a directory's mode can be judged from
// Lstat alone, and an already-strict directory must not need owner-read
// merely to be accepted.
func tightenTLSPathPerms(path string, want os.FileMode, wantDir bool) error {
	if wantDir {
		return tightenTLSDirPerms(path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // absent: caller loads (fails) and mints, or reports
		}
		if errors.Is(err, syscall.EACCES) {
			// The path exists but cannot be opened by this process at
			// all (e.g. a root-owned 0700 /etc/xpf/tls while a test or
			// unprivileged helper probes it). Nothing can be loaded
			// through it either, so the caller's LoadX509KeyPair fails
			// identically and mint's durable write surfaces the real
			// persistence error — the pre-#16060 behavior. Refusing
			// here would be stricter than the load itself and would
			// break callers that probe an inaccessible production path.
			return nil
		}
		if _, rerr := os.Readlink(path); rerr == nil {
			return fmt.Errorf("generated management TLS path %s is a symlink — refusing to follow it; remove the link so the pair can be re-minted", path)
		}
		return fmt.Errorf("open generated management TLS path %s for permission check: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat generated management TLS path %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("generated management TLS key %s is not a regular file (mode %s) — refusing to load it", path, fi.Mode())
	}
	if fi.Mode().Perm()&^want == 0 {
		return nil // already owner-only (or stricter): only tighten, never loosen
	}
	if err := tlsChmod(f, want); err != nil {
		return fmt.Errorf("tighten generated management TLS path %s to %04o: %w", path, want, err)
	}
	slog.Warn("tightened loose generated management TLS permissions on load",
		"path", path, "from_mode", fmt.Sprintf("%04o", fi.Mode().Perm()), "to_mode", fmt.Sprintf("%04o", want))
	return nil
}

// tightenTLSDirPerms asserts the generated TLS directory grants no
// group/other read or write access (#16060 fold). The mode is judged
// from Lstat (fstatat without following the final link) so an
// already-strict directory needs no descriptor at all: an execute-only
// 0111 directory — stricter than 0700 for the only purpose that matters
// here, since the 0600 key inside still gates the secret — is accepted
// and left untouched, as are 0700/0500/0000. (Opening such a directory
// O_RDONLY fails EACCES and O_RDWR fails EISDIR on Linux, so the
// descriptor-first shape used for the key would refuse a valid pair.)
// Execute-only group/other traversal is accepted deliberately: knowing
// the fixed cert.pem/key.pem names still yields nothing against a 0600
// key. Only a directory granting group/other read (listing) or write
// (planting) is loose; it is tightened to 0700 through an O_NOFOLLOW
// descriptor (never chmodded by path), and a loose directory that
// cannot be opened for repair is refused loudly. A symlinked or
// non-directory final component is refused; absence and EACCES on the
// Lstat itself (an untraversable parent, e.g. an unprivileged probe of
// root-owned /etc/xpf) preserve the pre-#16060 behavior — the load
// through such a path fails identically downstream.
func tightenTLSDirPerms(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.EACCES) {
			return nil
		}
		return fmt.Errorf("stat generated management TLS directory %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("generated management TLS path %s is a symlink — refusing to follow it; remove the link so the pair can be re-minted", path)
	}
	if !fi.IsDir() {
		return fmt.Errorf("generated management TLS directory %s is not a directory (mode %s) — refusing to use it", path, fi.Mode())
	}
	if fi.Mode().Perm()&0o066 == 0 {
		return nil // no group/other read/write: strict enough, never loosen
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		if _, rerr := os.Readlink(path); rerr == nil {
			return fmt.Errorf("generated management TLS path %s is a symlink — refusing to follow it; remove the link so the pair can be re-minted", path)
		}
		return fmt.Errorf("open loose generated management TLS directory %s for permission repair: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat generated management TLS directory %s: %w", path, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("generated management TLS directory %s is not a directory (mode %s) — refusing to use it", path, st.Mode())
	}
	if st.Mode().Perm()&0o066 == 0 {
		return nil // tightened (or swapped strict) since the Lstat
	}
	if err := tlsChmod(f, 0o700); err != nil {
		return fmt.Errorf("tighten generated management TLS path %s to %04o: %w", path, 0o700, err)
	}
	slog.Warn("tightened loose generated management TLS permissions on load",
		"path", path, "from_mode", fmt.Sprintf("%04o", st.Mode().Perm()), "to_mode", fmt.Sprintf("%04o", 0o700))
	return nil
}
