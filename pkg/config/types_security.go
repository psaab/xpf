package config

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
)

// Security policy domain: zones, policies, NAT, screen/IDS, address book,
// applications, flow/session, ALG, logging, IPsec/IKE, dynamic-address
// feeds, and the [edit schedulers] policy time-range scheduler.

// SchedulerConfig defines a time-based policy scheduler.
//
// The time-of-day window (StartTime/StopTime) is the "daily" window: it
// applies to every weekday that does not have a specific override in Days.
// A weekday present in Days overrides the daily window for that day (Junos
// per-day scheduling). AllDay marks the daily window as active for the whole
// day (`daily all-day`). StartDate/StopDate bound the scheduler to a calendar
// range; bounds accept either YYYY-MM-DD or Junos local wall-clock
// YYYY-MM-DD.HH:MM. A date-only stop is inclusive through that date, while a
// date-time stop is exclusive.
//
// Fail-closed invariant (#3849): a scheduler that resolves to NO window for a
// given instant (no daily window, no applicable per-day window, and no
// date range) is INACTIVE, not always-on. The runtime evaluator
// (pkg/scheduler.isWithinWindow) must never treat an absent window as
// always-permit — a policy `scheduler-name` scoped to a window that failed to
// compile must deny, not permit around the clock.
type SchedulerConfig struct {
	Name         string
	StartTime    string // daily-window start "HH:MM" or "HH:MM:SS"
	StopTime     string // daily-window stop "HH:MM" or "HH:MM:SS", exclusive
	StartDate    string // "YYYY-MM-DD" or "YYYY-MM-DD.HH:MM" (optional)
	StopDate     string // date-only inclusive or date-time exclusive (optional)
	Daily        bool   // `daily` recurrence keyword present
	AllDay       bool   // `daily all-day` — active the entire day
	DailyExclude bool   // `daily exclude` — never active in the daily window
	// Unresolvable (#16010) marks a scheduler whose tolerant-path compile
	// admitted an all-day + complete-window conflict (or another
	// scheduler-window-pair finding): the authored window has no single
	// faithful representation, and the runtime evaluates all-day before
	// time bounds, so keeping the union would resolve widest and enforce
	// permits all day. The runtime evaluator (pkg/scheduler.isWithinWindow)
	// fails closed for such a scheduler — never active — so permits fail
	// closed; the snapshot builder keeps scheduled DENY/REJECT rules
	// eligible (policyRuleInactiveForScheduler), since suppressing a deny
	// would fail open. Populated only on the tolerant path; strict
	// compilation rejects the conflict instead. Compile-time only; never
	// serialized.
	Unresolvable bool `json:"-"`

	// Days holds per-weekday overrides keyed by lowercase weekday name
	// ("monday".."sunday"). A present entry overrides the daily window for
	// that weekday. nil/empty when the scheduler has no per-day arms.
	Days map[string]*SchedulerDayWindow
}

// SchedulerDayWindow is a single day's time window inside a scheduler — the
// body of a `daily { ... }` or a `monday { ... }` (..`sunday`) container.
// A day is active when AllDay is set, or when the current time-of-day falls
// within [StartTime, StopTime); times accept HH:MM (seconds zero) and
// HH:MM:SS. Exclude forces the day inactive. An empty
// window (no times, no all-day, no exclude) is treated as CLOSED by the
// runtime evaluator (#3849 fail-closed).
type SchedulerDayWindow struct {
	StartTime string // "HH:MM" or "HH:MM:SS"
	StopTime  string // "HH:MM" or "HH:MM:SS"
	AllDay    bool   // active the entire day
	Exclude   bool   // never active this day
}

// DynamicAddressConfig defines dynamic address feed servers and address-name bindings.
type DynamicAddressConfig struct {
	FeedServers     map[string]*FeedServer
	AddressBindings map[string]*AddressBinding // keyed by address-name
}

// FeedServer defines a remote address feed source with optional per-feed paths.
type FeedServer struct {
	Name                        string
	URL                         string // explicit url (takes precedence)
	Hostname                    string // hostname for building URLs with per-feed paths
	UpdateInterval              int    // seconds (0 = default 3600)
	HoldInterval                int    // seconds; 0/unset = retain last-good forever on failure, >0 = drop to empty after N seconds (#2050)
	ShrinkGuardMinOldCount      int    // 0 = default 32; minimum old prefix count before shrink protection applies
	ShrinkGuardMinRetainPercent int    // 0 = default 50; retained ratio floor, [1,100]
	ShrinkGuardMinDrop          int    // 0 = default 16; minimum absolute prefix decrease
	FeedName                    string // single feed name
	// AllowedDestinationPrefixes opts this server's non-public IP-literal
	// destinations (and resolved answers) into the feed SSRF allowlist
	// (#16656): the runtime arm installs only when the destination falls
	// inside one of these prefixes. Empty means default-deny.
	AllowedDestinationPrefixes []string    // `allow-destination <prefix>` leaves
	FeedEntries                []FeedEntry // named feeds with per-feed paths
}

// MarshalJSON redacts the feed URL on every JSON render (#6703). A threat-feed
// URL routinely carries the subscription token in its query string, and the
// REST config-read surface json-encodes the compiled *Config directly, so the
// plain string field marshalled VERBATIM — while the `show security
// dynamic-address` surfaces have rendered it through RedactURL all along. This
// makes the two agree.
//
// The alias type sheds this method to avoid recursion while preserving every
// field, so a field added to FeedServer later is still marshalled.
func (f *FeedServer) MarshalJSON() ([]byte, error) {
	if f == nil {
		return []byte("null"), nil
	}
	type alias FeedServer
	v := alias(*f)
	v.URL = RedactURL(v.URL)
	// #6733: Hostname is the other credential-bearing slot on this struct. It
	// is named for what it IS, not for what it may carry, so the name-keyed
	// redaction pass never masked it — and an operator who writes
	// `user:token@feeds.example` here leaks it through the authenticated REST
	// GET. RedactURL leaves a bare hostname or host:port untouched (measured),
	// so this narrows nothing for an ordinary config.
	v.Hostname = RedactURL(v.Hostname)
	return json.Marshal(v)
}

// MarshalJSON redacts a credential embedded in a feed entry's PATH (#6733).
//
// A feed path is ordinarily a bare path (`/feeds/list.txt`), which RedactURL
// returns unchanged. It becomes credential-bearing when an operator writes a
// full URL here — the compiler joins Hostname and Path, so both slots accept
// one — and a `?token=SECRET` query is the common shape. Redacting the query
// costs nothing for a plain path and closes that.
//
// The alias type sheds this method to avoid recursion while preserving every
// field, so a field added to FeedEntry later is still marshalled.
func (e *FeedEntry) MarshalJSON() ([]byte, error) {
	if e == nil {
		return []byte("null"), nil
	}
	type alias FeedEntry
	v := alias(*e)
	v.Path = RedactURL(v.Path)
	return json.Marshal(v)
}

// FeedEntry is a named feed within a feed-server, with an optional path.
type FeedEntry struct {
	Name string
	Path string
}

// AddressBinding binds an address-name to one or more feed-names via a profile.
type AddressBinding struct {
	Name      string
	FeedNames []string // feed-names referenced in the profile
	// FailMode is the profile's `fail-mode` (#9689). "" or "retain" keeps the
	// #5645 behaviour: a binding with an unready feed is omitted, so its
	// policies fail closed and the previous-good snapshot stays enforced. "drop"
	// publishes the binding anyway once every unready feed was dropped by its
	// hold-interval, so an allowlist becomes permit-none and a denylist
	// deny-none, and later commits are not blocked by it.
	FailMode string
}

// SecurityConfig holds all security-related configuration.
type SecurityConfig struct {
	Zones    map[string]*ZoneConfig // keyed by zone name
	Policies []*ZonePairPolicies    // ordered list of zone-pair policy sets
	// MalformedZonePairs records diagnostics for policy contexts that cannot
	// be compiled into a valid zone pair: unsupported bracketed-list collapse
	// (#9246), an active from-zone policy without a to-zone destination (#12231),
	// or the #11346 mixed spelling with a destination in the container keys.
	// The strict uniform gate rejects these contexts. Tolerant loads warn and
	// skip the malformed context. The gate adds a synthetic global
	// LenientContentDropped carrier so the userspace snapshot builder
	// emits its existing __unsupported__ sentinel and the helper refuses the
	// whole snapshot (#12039). Keeping the source diagnostic here is necessary
	// because the malformed residue is no longer distinguishable from an
	// ordinary empty pair after AST compilation.
	// `json:"-"` keeps this compile-time diagnostic out of JSON/REST.
	// fingerprintIgnore separately excludes it from semantic comparisons:
	// the synthetic carrier and Warnings are the enforcement/diagnostic paths.
	MalformedZonePairs []string `json:"-"`
	// UnknownPoliciesChildren records unrecognized or policy-container-valid
	// non-enforcement direct children of `security policies`, plus qualified
	// misnested contexts (for example, `global policies polcy`, #12629).
	// Enforcement-bearing unknowns poison tolerant snapshots; known-benign
	// children only produce a warning. The persisted AST reconstructs this
	// compile diagnostic.
	UnknownPoliciesChildren []string `json:"-"`
	// EnforcementPoliciesChildren records policy-context children whose
	// opaque subtree does not match a known non-enforcement grammar.
	EnforcementPoliciesChildren []string `json:"-"`
	// EnforcementPoliciesContent retains the corresponding rejected content
	// shape for strict diagnostics and tolerant quarantine warnings.
	EnforcementPoliciesContent []string `json:"-"`
	// GlobalPolicies are global rules applied to all zone pairs.
	GlobalPolicies []*Policy
	DefaultPolicy  PolicyAction // global fallback policy (permit-all or deny-all)
	NAT            NATConfig
	Screen         map[string]*ScreenProfile // keyed by profile name
	AddressBook    *AddressBook
	// NamedAddressBooks holds `security address-book <name>` books
	// (#15672), keyed by book name. Attached books are folded into their
	// attached zones by resolveNamedAddressBooks15672 during compile.
	NamedAddressBooks map[string]*NamedAddressBook `json:",omitempty"`
	Log               LogConfig
	Flow              FlowConfig
	ALG               ALGConfig
	IPsec             IPsecConfig
	// PKI (#15752, G18-01) captures `security pki` ca-profiles. xpf has no
	// SCEP/CMPv2/CRL lifecycle runtime: the stanza is captured so
	// ValidateConfig can emit the accepted-only advisory instead of the
	// gateway local-certificate dangling with no defining subsystem and
	// no warning. Certificate files themselves are operator-provisioned
	// under the swanctl x509 directories (strongSwan loads by filename).
	PKI                *PKIConfig
	DynamicAddress     DynamicAddressConfig
	SSHKnownHosts      map[string][]SSHKnownHostKey // host -> keys
	PolicyStatsEnabled bool                         // policy-stats system-wide enable
	PreIDDefaultPolicy *PreIDDefaultPolicy          // pre-id-default-policy
	// DefaultPolicyLogSessionInit / DefaultPolicyLogSessionClose carry
	// `security policies default-policy-log session-init|session-close`
	// (#3534, split from #3363 Part 2). They request RT_FLOW session logging
	// for flows that hit the IMPLICIT default-policy verdict (no matching
	// zone-pair/global/wildcard rule), mirroring a named policy's `then log`
	// selection. Wired to the dataplane via ConfigSnapshot.DefaultLogSessionInit
	// /Close → the Rust default-verdict result. The session-init/session-close
	// records only fire for a default-PERMIT verdict (which installs a session);
	// a default-DENY/REJECT verdict installs no session and is already logged
	// unconditionally via the policy-deny RT_FLOW record, so the flags are inert
	// there (commit emits a WARNING — validateDefaultPolicyLogWarnings).
	DefaultPolicyLogSessionInit  bool
	DefaultPolicyLogSessionClose bool
	// PolicyRematch / PolicyRematchExtensive carry `security policies
	// policy-rematch [extensive]` (#4233), and both are ENFORCED.
	//
	// #9387: this comment used to say xpf "does not yet perform any session
	// invalidation on commit (tracked as the enforcement feature #4234)" and
	// that "commit emits an accepted-only advisory". Both statements were false
	// by the time they were read. `changedPolicyRuntimeIDs`
	// (pkg/daemon/daemon_policy_invalidate.go) gates on PolicyRematch and clears
	// the sessions of every surviving policy whose match or action changed —
	// plus, since #4343, one whose scheduler binding went active -> inactive.
	// PolicyRematchExtensive adds the #8993 arm: the sessions of an UNCHANGED
	// policy are cleared too when a referenced address-book / application
	// object's DEFINITION changed, compared through
	// dpuserspace.PolicyResolvedFingerprints rather than the policy's own text.
	// No commit advisory is emitted for either knob (compiler_validate_warn.go
	// records why: telling an operator a capability is missing when it exists is
	// the failure, not the fix).
	//
	// #9387: the `?`-completion `desc` for this leaf (schema_security.go) said
	// "(accepted-only; unenforced)" for BOTH the core knob and `extensive` long
	// after each shipped. `desc` is the text `?` puts in front of an operator, so
	// it is the one place where a stale capability claim does real damage. The
	// doctrine was already written down in compiler_validate_warn.go, in the very
	// commit that REMOVED the matching advisory: "Leaving the old one would tell
	// an operator a capability is missing when it exists ... and would do it in
	// operator-facing text rather than in a comment." The advisory was removed
	// under that rule; the `?` help was not.
	//
	// Both are OFF BY DEFAULT — there is no defaulting code, the zero value IS
	// the default, matching Junos where `policy-rematch` is opt-in. So on a stock
	// box commit-time invalidation does not run at all, which is what makes the
	// `?`-help text for this leaf load-bearing rather than cosmetic: an operator
	// who is told the knob does nothing will not set it, and then has neither
	// mechanism.
	PolicyRematch          bool
	PolicyRematchExtensive bool
}

// FlowConfig holds flow/session behavior and timeout configuration.
type FlowConfig struct {
	TCPSession                  *TCPSessionConfig
	UDPSessionTimeout           int // seconds, 0 = default (60s)
	ICMPSessionTimeout          int // seconds, 0 = default (60s — DEFAULT_ICMP_SESSION_TIMEOUT_NS, userspace-dp/src/session/mod.rs)
	TCPMSSAllTCP                int // TCP MSS clamp for all forwarded TCP (0 = disabled) (#2486)
	TCPMSSIPsecVPN              int // TCP MSS clamp for IPsec VPN traffic (0 = disabled) — rejected at commit (#2486: no IPsec context in the userspace forward path)
	TCPMSSGreIn                 int // TCP MSS clamp for GRE ingress traffic (0 = disabled)
	TCPMSSGreOut                int // TCP MSS clamp for GRE egress traffic (0 = disabled)
	AllowDNSReply               bool
	AllowEmbeddedICMP           bool
	AllowUnstampedFabricIngress bool // restore legacy MAIN handling for absent fabric stamps (#11061)
	// RequireAuthenticatedFabricStamps is the #16023 opt-in: when set, the
	// userspace dataplane honours a V1/V2 fabric stamp only if it arrives
	// on a fabric link the control plane marked link-authenticated
	// (operator MACsec / 802.1X). Unauthenticated stamps drop as Invalid.
	// Off by default preserves #10105 document-and-constrain behaviour.
	RequireAuthenticatedFabricStamps bool
	// DropForeignSessionHits is the #16044 opt-in
	// (`security flow drop-foreign-session-hits`): when set, the
	// userspace dataplane drops a session hit whose live arrival zone
	// is not the zone that admitted the session, instead of the #9519
	// adjudicate-in-place default (judge by the arrival zone, forward
	// on the owner's entry/NAT/egress on permit). Off by default
	// preserves asymmetric / multi-homed arrival forwarding.
	DropForeignSessionHits bool
	// DefaultSourceSessionLimit overrides the userspace dataplane's built-in
	// per-(ingress zone, source IP, worker) session quota (default 4096,
	// #11057, #19317). When DefaultSourceSessionLimitSet is false, the built-in
	// default (4096/worker) applies. When DefaultSourceSessionLimitSet is true:
	//   - DefaultSourceSessionLimit == 0 ("unlimited"): disables the default
	//     per-source quota on zones without an explicit screen limit-session.
	//   - DefaultSourceSessionLimit > 0: enforces that per-worker ceiling.
	DefaultSourceSessionLimit    int  `json:",omitempty"`
	DefaultSourceSessionLimitSet bool `json:",omitempty"`
	GREPerformanceAcceleration   bool
	PowerModeDisable             bool
	SynFloodProtectionMode       string // "syn-cookie" or "" (default = drop)
	Traceoptions                 *FlowTraceoptions
	AgingEarlyAgeout             int // seconds (0 = disabled)
	AgingHighWatermark           int // percent of max sessions (0 = disabled)
	AgingLowWatermark            int // percent of max sessions (0 = disabled)
	// AgingUnknownLeaves records `security flow aging` child keywords the
	// compiler does not recognize (#3440 H2). The aging subtree previously
	// silently dropped any unknown leaf; compileFlow now records them so
	// validateFlowAgingStrict can reject them at commit (mirrors
	// ScreenProfile.UnknownLeaves / #3318).
	AgingUnknownLeaves []string
	// #4231 (fable-167 P-3): five `security flow` knobs that commit but are
	// NOT enforced by the userspace AF_XDP dataplane. Typed here (with schema
	// leaves + compileFlow parsing) so the operator gets completion + value
	// validation and an accepted-only commit advisory
	// (compiler_validate_warn.go, the #2078 doctrine) instead of the previous
	// silent drop. The two duration knobs are seconds (0 = unset / absent); the
	// three toggles are presence booleans. None reach the dataplane wire.
	RouteChangeTimeout           int  // seconds (0 = unset)
	SyncICMPSession              bool // no-op: xpf syncs ICMP sessions to the HA peer unconditionally
	ForceIPReassembly            bool // accepted-only
	MulticastSessionLifetime     int  // seconds (0 = unset)
	PreserveIncomingFragmentSize bool // accepted-only
}

// FlowTraceoptions holds flow trace debugging configuration.
type FlowTraceoptions struct {
	File          string   // log file name
	FileSize      int      // max file size in bytes
	FileCount     int      // number of rotated files
	Flags         []string // trace flags (e.g. "basic-datapath", "session")
	PacketFilters []*TracePacketFilter
}

// TracePacketFilter defines a packet filter for flow tracing.
type TracePacketFilter struct {
	Name              string
	SourcePrefix      string
	DestinationPrefix string
	Protocol          string // protocol name (tcp|udp|icmp|...) or number
	// InvalidPrefix marks a filter that must fail closed (match-none): a
	// source/destination prefix node PRESENT but empty, an empty/unknown/0/
	// out-of-range protocol, or no selector at all (no prefix and no protocol).
	// An empty string alone is indistinguishable from an absent selector once
	// it reaches the runtime, but the two have opposite intent: an absent
	// selector on an otherwise-constrained filter is legitimate, while any of
	// the above would — if treated as "no constraint" — collapse the filter to
	// match EVERY event (#3422 M01, #15679). The compiler, which alone sees
	// the AST, sets this so NewTraceWriter can fail the filter closed. The
	// strict commit gate rejects these loudly; this carries the conclusion
	// through the lenient load / peer-sync path.
	InvalidPrefix bool
}

// ALGConfig holds ALG (Application Layer Gateway) disable flags.
type ALGConfig struct {
	DNSDisable  bool
	FTPDisable  bool
	SIPDisable  bool
	TFTPDisable bool
	// PPTPDisable records `security alg pptp disable` (#15655 V12-01). The
	// Rust dataplane implements the RFC 2637 PPTP ALG (TCP/1723 control
	// learning + GRE v1 Call-ID association); this flag gates it via
	// ALG_DISABLE_PPTP (0x10) in algDisableFlags.
	PPTPDisable bool
	// UnsupportedProtos records `security alg <proto>` stanzas whose proto is
	// NOT one of the five the compiler wires (dns/ftp/sip/tftp/pptp) — e.g.
	// h323, msrpc, rsh, sql, talk (#4232, fable-167 P-4a). Junos configures
	// ALG behavior for these; xpf silently dropped the whole stanza.
	// compileALG now records the unrecognized proto names so
	// validateSecurityAcceptedOnly (compiler_validate_warn.go) can emit an
	// accepted-but-inert advisory. The names are recorded in config order so
	// the warning is deterministic.
	UnsupportedProtos []string
	// InertSubstatements records Junos-valid sub-statements of the five
	// modeled ALG classes that xpf accepts but does not implement
	// (#16814), as fully-qualified "<proto> <statement>" labels in config
	// order (e.g. "dns doctoring"). compileALG records them so
	// ValidateConfig can emit the accepted-but-inert advisory; the
	// modeled `disable` flags above are NOT recorded here because they
	// retain their existing control semantics.
	InertSubstatements []string `json:",omitempty"`
}

// TCPSessionConfig holds TCP session timeout configuration.
//
// flow_tcp_timeouts_6539.go is the SINGLE authority for two facts about the
// four timeout leaves: which ones the dataplane enforces
// (TCPSessionTimeoutEnforcement) and what window each falls back to when the
// operator leaves it unset (TCPSessionTimeoutDataplaneDefault). Both are read
// by all three `show` surfaces.
//
// Deliberately not restated here. These fields used to carry per-field
// "NOT enforced" comments and the type doc used to describe the #6539
// enforced/unenforced split; #7342 made all four enforced and every one of
// those sentences silently became false, because the guard that exists binds
// the wire carrier to the TABLE and nothing binds prose to a table. A comment
// that repeats the authority is one more place to be wrong the next time the
// authority moves, so the pointer above is all that is kept.
type TCPSessionConfig struct {
	EstablishedTimeout int
	InitialTimeout     int
	ClosingTimeout     int
	TimeWaitTimeout    int
	NoSynCheck         bool // allow non-closing mid-stream TCP transit misses (#10703)
	NoSynCheckInTunnel bool // allow mid-stream TCP for tunnel traffic only (#15753)
	// FinInvalidateSession (`fin-invalidate-session`, #16581): Junos
	// invalidates (tears down) the session immediately when the close
	// handshake's FIN/ACK sequence completes, rather than holding it for
	// the TIME_WAIT/closing window.
	FinInvalidateSession bool
	RstInvalidateSession bool // immediately expire session on RST (#15753)
	// RstSequenceCheck (`security flow tcp-session rst-sequence-check`,
	// #15753/#19298): validate RST sequence against tracked endpoint receive-next.
	// Junos default-on; when configured beside NoSequenceCheck, keeps exact RST
	// sequence validation enforced while non-RST sequence checks stay disabled.
	RstSequenceCheck bool
	// MaximumWindow (`maximum-window <bytes>`, #15753): cap on tracked
	// TCP receive window used for sequence validation. 0 = default.
	MaximumWindow int
	// TimeWaitStateSessionTimeout (`time-wait-state session-timeout`, #15753):
	// TIME_WAIT window proper; overrides TimeWaitTimeout at snapshot build.
	TimeWaitStateSessionTimeout int
	// TimeWaitStateSessionAgeout (`time-wait-state session-ageout`, #15946):
	// TIME_WAIT sessions age out on the service-based established timeout.
	TimeWaitStateSessionAgeout bool
	// TimeWaitStateApplyToHalfClosed (`time-wait-state
	// apply-to-half-close-state`, Junos spelling; the xpf spelling
	// `apply-to-half-closed-state` is a deprecated alias for the same
	// leaf, #16581): TIME_WAIT window also governs half-closed
	// (single-FIN) sessions.
	TimeWaitStateApplyToHalfClosed bool
	// NoSequenceCheck disables TCP sequence-number validation for flow
	// sessions (`set security flow tcp-session no-sequence-check`, #2008 M9).
	// When set, sequence tracking still records bounds but the poll path
	// does not reject out-of-window FIN (or RST, unless RstSequenceCheck is
	// also configured, #15753/#19298).
	NoSequenceCheck bool
	// StrictSynCheck records `set security flow tcp-session strict-syn-check`
	// (#8296). It is carried to the transit session-MISS gate, where it requires
	// SYN-first admission and overrides NoSynCheck when both are set.
	StrictSynCheck bool
}

// LogConfig holds logging/syslog configuration.
type LogConfig struct {
	Mode            string // "stream" or "event"
	Format          string // "sd-syslog", "syslog", "binary", "structured"
	SourceInterface string // interface for source address
	// SourceAddress is the global `security log source-address` (#15270).
	// Apply precedence per stream: stream SourceAddress > stream
	// SourceInterface > global SourceAddress > global SourceInterface.
	SourceAddress string
	Streams       map[string]*SyslogStream
	Report        bool // enable session aggregation reporting (security log report)
	// Profiles holds Junos `security log profile <name>` objects (#2008
	// H7). Before this was added the whole `profile` stanza parsed but was
	// silently discarded (no schema child, no compiler case) — a config
	// such as `vsrx-ha.conf`'s `profile default-syslog { stream-name ...;
	// default-profile; }` committed with no effect and no validation. It
	// is now compiled and cross-referenced against Streams at commit.
	Profiles map[string]*LogProfile
}

// LogProfile is a Junos `security log profile <name>` object: a named log
// routing profile that targets a configured stream and may be marked the
// default profile (#2008 H7). xpf's per-stream routing is a Junos superset
// — every stream whose category/severity filter matches receives the
// event — so a profile's StreamName names the stream that carries its
// events and DefaultProfile records the operator's default designation.
// No dispatch change is required: the runtime already routes by stream.
// The compiler cross-references StreamName against LogConfig.Streams so a
// profile naming a non-existent stream is rejected at commit rather than
// silently dropped (see validateLogProfileStreamReferencesStrict).
type LogProfile struct {
	Name           string
	StreamName     string // references LogConfig.Streams[StreamName] when set
	DefaultProfile bool   // `default-profile;` — operator's default designation
}

// SyslogTransport defines the transport protocol for a syslog stream.
type SyslogTransport struct {
	Protocol   string // "udp" (default), "tcp", "tls"
	TLSProfile string // TLS profile name (for protocol=tls)
}

// SyslogStream defines a syslog forwarding destination.
type SyslogStream struct {
	Name          string
	Host          string
	Port          int    // default 514
	Severity      string // any|emergency|alert|critical|error|warning|notice|info|debug|none, or "" (no filter) — full logging.ParseSeverity domain (#5523 C179-046)
	Facility      string // "local0".."local7", "user", "daemon", or "" (default: local0)
	Format        string // per-stream format override
	Category      string // "all", or specific category
	SourceAddress string // source IP for this stream
	// SourceInterface is the per-stream `source-interface` (#6875). It is
	// RESOLVED to an address at apply time, so it is a lower-precedence way of
	// saying the same thing as SourceAddress:
	//
	//	SourceAddress  >  SourceInterface  >  LogConfig.SourceInterface (global)
	//
	// An explicitly configured address beats one derived from an interface, and
	// both beat the global fallback. Before #6875 this leaf parsed (the stream
	// subtree is open-world) and was compiled by nothing, so a per-stream
	// source-interface committed clean and the stream sourced from the global
	// setting or from nothing.
	SourceInterface string
	Transport       SyslogTransport
}

// SSHKnownHostKey represents a known SSH host key.
type SSHKnownHostKey struct {
	Type string // "ecdsa-sha2-nistp256-key", "ssh-rsa-key", etc.
	Key  string
}

// PreIDDefaultPolicy defines a pre-identification default policy.
type PreIDDefaultPolicy struct {
	LogSessionInit  bool
	LogSessionClose bool
}

// ZoneConfig represents a security zone.
type ZoneConfig struct {
	Name          string
	Description   string
	Interfaces    []string
	ScreenProfile string // reference to screen profile name
	// ScreenProfileConfigured distinguishes an authored empty binding from
	// no screen statement (#10973). The compiler derives this provenance bit
	// from the source statement; keep it out of JSON because valid commits
	// always carry a non-empty ScreenProfile, while tolerant-load diagnostics
	// that depend on an empty authored binding are separately exposed through
	// ScreenMissingProfiles. ConfigFingerprint includes it because it changes
	// tolerant-load behavior.
	ScreenProfileConfigured bool `json:"-"`
	// UnknownZoneChildren records security-zone child keywords the compiler
	// does not model (#11575, the zone instance of the #3318 class).
	// compileZones switched only on known child names with no default case,
	// so a misspelled child (e.g. a typo'd `screen` keyword) was silently
	// dropped — the operator believed a protection was enabled when it was
	// absent, and the tolerant load / peer-sync path published no warning.
	// The #11575 gate below rejects (strict) or warns (tolerant).
	UnknownZoneChildren []string `json:"-"`
	// DroppedEnforcementChild marks any unrecognized child in a security zone.
	// The tolerant path cannot determine whether unknown content carries
	// enforcement, so it quarantines the zone rather than applying an
	// incomplete stanza or resolving missing zone-local objects globally.
	DroppedEnforcementChild bool `json:"-"`
	// DroppedEnforcementInterfaces retains authored membership solely so the
	// tolerant compiler can quarantine conflicts after clearing poisoned zone
	// bindings from the returned config.
	DroppedEnforcementInterfaces []string `json:"-"`
	HostInboundTraffic           *HostInboundTraffic
	// InterfaceHostInbound holds per-interface host-inbound-traffic overrides
	// (#3362), keyed by the interface ref exactly as it appears under
	// `security zones security-zone <z> interfaces <ref>` (e.g. "ge-0/0/0.0").
	// Junos models host-inbound-traffic at BOTH the zone level (HostInboundTraffic
	// above, applies to every interface in the zone) and the interface level
	// (here, applies only to that interface). An interface that declares an
	// interface-level stanza is described ENTIRELY by it: the stanza REPLACES the
	// zone-level one for that interface (#6515; Junos: "Interface configuration
	// overrides that of the zone"), and a present-but-EMPTY stanza is a deny-all
	// override rather than a fallback to the zone set. The resolution SSOT is
	// config.EffectiveHostInboundTokens. A zone is
	// host-inbound-ENFORCING if it declares a zone-level stanza OR carries any
	// interface-level override here — so an operator can expose a service
	// (e.g. ssh) on one interface of a zone while denying it on the others by
	// setting the override only on the exposed interface and leaving the
	// zone-level set empty. nil/empty = no per-interface override (pre-#3362
	// zone-wide-only behaviour).
	InterfaceHostInbound map[string]*HostInboundTraffic
	// DHCPScopeWithheld records the interface refs from which this zone's
	// ZONE-LEVEL `dhcp` / `bootp` authorization is WITHHELD (#7490), keyed by
	// the ref as the zone's Interfaces list spells it AND by each configured
	// unit beneath a bare physical ref.
	//
	// DERIVED, not authored: stamped by resolveDerivedConfig (P5) via
	// stampZoneDHCPScopeWithheld, because the answer needs the whole *Config
	// (the dhcp-local-server / dhcp-relay membership and the interface's own
	// DHCP client) while every consumer of the resolution has only a
	// *ZoneConfig. Carrying it here is what lets
	// InterfaceHostInboundEffective apply the flip with NO signature change,
	// so all sixteen diagnostic surfaces move with enforcement instead of
	// having to be migrated one by one — the #6640 divergence class.
	//
	// nil/absent = withheld from nothing, which is the pre-#7490 behaviour. A
	// hand-built ZoneConfig that never went through the compiler therefore
	// keeps the OLD, WIDER admission rather than silently narrowing.
	DHCPScopeWithheld map[string]bool
	// ResolvedInterfaceOverrides holds the EFFECTIVE per-interface override
	// for every spelling the dataplane binds (#9821): each authored ref
	// under its raw spelling AND its canonical Literal, plus every
	// configured unit beneath a bare (incl. dotted-bare) ref. Values are
	// merged physical∪unit unions (#3720) over FRESH structs, never aliases
	// of the authored stanzas.
	//
	// DERIVED, not authored: stamped by resolveDerivedConfig via
	// stampResolvedInterfaceOverrides (adjacent to the scope-withhold
	// stamp), because InterfaceHostInboundOverride (a *ZoneConfig method
	// reaching sixteen diagnostic surfaces plus the nft enforcement path)
	// cannot take a *Config. Consulted by that method: hit → stamped
	// value (normalized on return exactly as the legacy walk normalizes);
	// miss with a stamped (non-nil) map → authoritative ABSENT (any
	// authored physical would have fanned down to cover the query, so
	// absence proves no governing override — this ALIGNS the method with
	// the runtime map, which has no key for unlisted units either); nil
	// map (hand-built cfgs bypassing compile) → the legacy first-dot
	// walk, byte-identical.
	//
	// ResolvedInterfaceDeclared is the declared-interface set the stamp
	// was built against (present-and-non-nil names only, #5886). The
	// method resolves probe spellings through the shared splitter over
	// this set so alias queries (`p.0.001`) reach their canonical key
	// (`p.0.1`) without a *Config. Always stamped together with
	// ResolvedInterfaceOverrides; either nil means "unstamped".
	ResolvedInterfaceOverrides map[string]*HostInboundTraffic
	ResolvedInterfaceDeclared  map[string]bool
	TCPRst                     bool // send TCP RST for non-SYN TCP transit session misses
	// #15670 (V3-02): standard Junos security-zone children. Parsed onto
	// the zone so they no longer trip the closed-world strict reject or
	// the #11575 DroppedEnforcementChild whole-zone quarantine. None has
	// a dataplane runtime today; ValidateConfig emits an accepted-only
	// advisory naming each configured knob (white-list included — it is
	// enforcement-bearing screen-bypass state, so silence would claim a
	// bypass that never happens; see validateZoneChildren15670).
	ApplicationTracking        bool                        // `application-tracking` (AppTrack telemetry)
	SourceIdentityLog          bool                        // `source-identity-log` (user/group in session log)
	EnableReverseReroute       bool                        // `enable-reverse-reroute`
	UnidirectionalRefresh      bool                        // `unidirectional-session-refreshing`
	AdvancePBRProfile          string                      // `advance-policy-based-routing-profile <name>`
	AdvancedConnectionTracking *AdvancedConnectionTracking // `advanced-connection-tracking { ... }`
	WhiteList                  []string                    // `white-list <screen white-list name> ...` (screen-bypass allowlist refs)
	// AddressBook is the zone-local address book (#3061). A policy whose
	// from-zone (source-address) or to-zone (destination-address) is this
	// zone resolves a name against this book FIRST, then falls back to the
	// global SecurityConfig.AddressBook. Resolved into the global book under
	// zone-qualified internal names by resolveZoneLocalAddressBooks during
	// compile, so the dataplane resolution path stays global-only.
	AddressBook *AddressBook
	// Functional marks a zone compiled from a Junos functional-zone stanza
	// (`security zones functional-zone management`, #16831). Junos: "Traffic
	// entering management zones does not match policies; therefore, traffic
	// cannot transit out of any other interface if it was received in the
	// management interface." A functional zone is host-only: zone-pair
	// policies naming it are rejected at strict commit, global/default
	// policy matching excludes it, and the dataplane drops transit
	// ingress/egress on its interfaces while host-inbound treatment
	// (HostInboundTraffic above) still applies. Authored only by the
	// functional-zone compile arm in compileZones; a literal
	// `security-zone management` never sets it, so the twin control config
	// keeps ordinary transit semantics. `json:"-"`: the flag reaches the
	// dataplane on the ZoneSnapshot wire (functional), not via Config JSON.
	Functional bool `json:"-"`
}

// AdvancedConnectionTracking is the zone-level
// `advanced-connection-tracking { mode ...; timeout ...;
// track-all-policies-to-this-zone; }` stanza (#15670). Mode is one of
// allow-any-host / allow-target-host / allow-target-host-port; Timeout
// is seconds (0 = unset). Accepted-only: xpf has no ACT table runtime.
type AdvancedConnectionTracking struct {
	Mode             string
	Timeout          int
	TrackAllPolicies bool
}

// HostInboundTraffic defines what services are permitted to the firewall itself.
// The compiler normalizes Junos `except` modifiers into the positive token
// slices, so all downstream consumers continue to share the existing
// host-inbound admission representation.
type HostInboundTraffic struct {
	SystemServices []string // ssh, ping, dns, etc.
	Protocols      []string // ospf, bgp, etc.
	// UnknownChildren records inner keywords discarded by this typed view so
	// strict compilation can reject them and tolerant loads can retain warnings.
	UnknownChildren []string `json:"-"`

	// Exclusion provenance for Junos `except` modifiers. The parser
	// materializes filtered positives immediately; the exclusions are kept so
	// repeated same-key blocks (mergeHostInbound) and the #3720 physical/unit
	// union (MergeHostInboundTraffic, #12317) can reapply them without
	// re-admitting an excluded token. They therefore shape enforcement: a copy
	// that keeps only the exported fields silently drops them, so copy through
	// cloneHostInbound or MergeHostInboundTraffic.
	systemServicesExcept []string
	protocolsExcept      []string
	systemServicesHasAll bool
	protocolsHasAll      bool
	// systemServicesHasFullAdmit records that the authored stanza carried
	// an effective `any-service` token, even when #16000 poison stripped
	// it from SystemServices. The #12054 full-admit gate reads this (via
	// hostInboundFullAdmitToken) so its inert-except diagnostic survives
	// the poison without the token reaching enforcement.
	systemServicesHasFullAdmit bool
	// Preserve wrong-case spellings that a case-insensitive exclusion may
	// remove before the strict token gate can reject them.
	nonCanonicalSystemServices []string
	nonCanonicalProtocols      []string
}

// SortedInterfaceHostInboundRefs returns the interface refs that declare a
// per-interface host-inbound-traffic override (#3362), sorted for a stable
// presentation order. It is the SSOT for the REST/gRPC zone-inventory
// projection (#3328) so both surfaces iterate the overrides identically.
// Returns nil for a zone with no per-interface overrides.
func (z *ZoneConfig) SortedInterfaceHostInboundRefs() []string {
	if z == nil || len(z.InterfaceHostInbound) == 0 {
		return nil
	}
	refs := make([]string, 0, len(z.InterfaceHostInbound))
	for ref := range z.InterfaceHostInbound {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	return refs
}

// ZonePairPolicies contains ordered policies for a from-zone/to-zone pair.
type ZonePairPolicies struct {
	FromZone string
	ToZone   string
	Policies []*Policy
}

// Policy is a single security policy rule.
type Policy struct {
	Name               string
	Description        string
	Match              PolicyMatch
	Action             PolicyAction
	Log                *PolicyLog
	Count              bool
	SchedulerName      string // reference to SchedulerConfig name
	CoSForwardingClass string `json:",omitempty"` // L7/late-binding CoS forwarding-class override (#19583)
	PBRRoutingInstance string `json:",omitempty"` // L7/late-binding PBR routing-instance override (#19583)
	// terminalActions records, in config order, the terminal action tokens
	// (permit/deny/reject) parsed under this policy's `then` stanza. It
	// exists only to drive the commit-time validator
	// (validatePolicyTerminalActionStrict, #3043): a policy MUST resolve to
	// exactly one terminal action. Zero tokens (a log-only/count-only or
	// typo'd `then`) historically fell through to Action's zero value
	// (PolicyPermit) — a silent fail-OPEN; more than one token resolved
	// last-wins (the conflicting actions were silently collapsed by child
	// visitation order). The typed Config is never serialized, so this
	// unexported field carries no persistence / back-compat obligation.
	terminalActions []PolicyAction
	// schedulerNames records, in config order, every `scheduler-name`
	// value authored under this policy (#14449). It exists only to drive
	// the commit-time validator (validateDuplicatePolicySchedulerName14449):
	// SchedulerName holds the last value (author-order last-wins), but a
	// policy MUST name at most one distinct scheduler — two differing
	// values otherwise resolved silently to the FIRST via FindChild,
	// which could install the wide window while the operator's last
	// value selected the narrow one. Identical repeats stay legal. The
	// typed Config is never serialized, so this unexported field carries
	// no persistence / back-compat obligation (same doctrine as
	// terminalActions above).
	schedulerNames []string
	// UnknownChildren records DIRECT children of a `policy <name>` node whose
	// keyword the compiler does not read (match / then / description /
	// scheduler-name). They feed the #4232 probable-typo advisory. Unknown
	// direct children poison tolerant loads except for scalar one-edit
	// `description` typos with at most one value token and no children, and
	// Junos apply statements skipped by the policy poison gate (#12234).
	// Unresolved tails on known scalar leaves are separately poisoned (#12634).
	// Recorded in config order for deterministic warnings.
	UnknownChildren []string
	// LenientContentDropped marks a policy the TOLERANT compile path
	// (CompileConfigLenient / CompileConfigForNodeLenient) accepted only by
	// DOWNGRADING a hard reject to a warning when dropped enforcement content
	// could alter a rule, or an undefined-scheduler DENY/REJECT would otherwise
	// load inactive: a MISSING required match dimension (#3044), an UNSUPPORTED
	// `match` leaf (#3113, incl. #3142/#3673), an unsupported `then permit`
	// modifier (#3114), an unrecognized `then` sibling (#11013), a DENY/REJECT
	// referencing an undefined scheduler (#12244), an unknown direct child
	// except a scalar one-edit `description` typo with at most one value token
	// and no children or a Junos apply statement (#12234), or unresolved
	// trailing content on a known scalar policy leaf (#12634). Missing match
	// content can widen a policy because empty match dimensions mean match-ANY;
	// dropped policy actions or subtrees can leave a direct permit active when
	// the authored enforcement intent differed.
	// Strict gates reject unsupported content and strict schema
	// validation rejects unknown policy children.
	//
	// For authored policy content, compilePolicy derives dropped-content causes;
	// runEarlyStrictAndFolds also sets this for an undefined-scheduler DENY/REJECT
	// (#12244). Neither derives it from raw AST / wire, so both HA peers recompute
	// it identically. The #12039 uniform gate also sets it on a synthetic global
	// carrier when a malformed zone-pair context was skipped before any authored
	// Policy could compile; the same lowerer then refuses the snapshot without
	// inventing a pair.
	// The userspace snapshot builder (buildOneRuleSnapshot) poisons a flagged
	// policy with the __unsupported__ application sentinel so the Rust integrity
	// preflight rejects the WHOLE snapshot (previous-good retained; fresh-boot
	// default-deny) — an action-agnostic fail-CLOSED that prevents incomplete
	// enforcement from being installed.
	//
	// #9571 adds one cause that is not a dropped leaf: the tolerant #8752 fold
	// merged repeated same-named statements into a policy that PERMITS although
	// one statement said deny or reject. The merge drops the first-match boundary
	// that kept the permit off the denied traffic, which is the same harm (a
	// permit broader than the operator configured), so it carries the same flag.
	// markFoldWidenedPolicies9571 sets it after the compile.
	// #14968 adds the semantic sibling: the fold merged statements whose
	// match/scheduler gating is not the union of the statements (a
	// cross-product permit, an excluded-set or scheduler inherited by a
	// surviving deny), so the merged policy would enforce gating no
	// statement authored even though no action was widened.
	// foldChangesPolicySemantics14968 decides it; the same marking applies.
	LenientContentDropped bool
	// MalformedZonePairShapes carries the compiler-recorded malformed context
	// diagnostics on the synthetic #12039 poison carrier so the userspace
	// rejection mirror can name the offending shape (#12288). Authored policies
	// leave it empty.
	//
	// `json:"-"` keeps this compile-time diagnostic out of JSON/REST.
	// fingerprintIgnore also excludes it from semantic comparisons.
	MalformedZonePairShapes []string `json:"-"`
	// UnknownSecurityPoliciesChildren carries the skipped keyword diagnostics
	// on the synthetic #12217 poison carrier so the userspace rejection mirror
	// can name the omitted policy-container children. Authored policies leave
	// it empty.
	// `json:"-"` keeps this compiler diagnostic out of JSON/REST and
	// fingerprintIgnore excludes it from semantic comparisons.
	UnknownSecurityPoliciesChildren []string `json:"-"`
}

// PolicyMatch defines what traffic a policy matches.
type PolicyMatch struct {
	SourceAddresses       []string // address-book names or "any"
	DestinationAddresses  []string
	Applications          []string // application names or "any"
	DynamicApplications   []string `json:",omitempty"` // L7 DPI dynamic-application names (#19583)
	ApplicationCategories []string `json:",omitempty"` // L7 DPI application categories (#19583)
	// SourceAddressExcluded inverts the source-address match sense:
	// when true the policy matches every source EXCEPT those named in
	// SourceAddresses (Junos `match source-address-excluded`).
	SourceAddressExcluded bool
	// DestinationAddressExcluded inverts the destination-address match
	// sense (Junos `match destination-address-excluded`).
	DestinationAddressExcluded bool
	// FromZones and ToZones carry the optional from-zone/to-zone match
	// context of a Junos GLOBAL policy (#3148, #4626). A Junos global policy
	// may narrow which zone pairs it applies to with
	// `match { from-zone [ <z> ... ]; to-zone [ <z> ... ]; }`; an empty
	// slice means "all zones" (the historical global behaviour). Each side
	// is a zone SET: a packet's from-zone must be in FromZones AND its
	// to-zone must be in ToZones for the global to apply (#4626 M03). A
	// single-zone scope is a one-element slice — bit-identical to the
	// pre-#4626 single-string model. These fields are only meaningful for
	// global policies — zone-pair policies derive their zones from the
	// surrounding from-zone/to-zone stanza, so the compiler never populates
	// these for them. The global policy is still evaluated in the GLOBAL
	// tier ordering (after exact zone-pair and the #3090
	// from-any/to-any/both-any wildcard tiers); the zone context is an
	// extra match predicate, not a tier promotion. The compiler sorts and
	// de-duplicates each slice so display is stable and HA expansion is
	// order-symmetric.
	FromZones []string
	ToZones   []string
	// #19584: GeoIP country (ISO 3166-1 alpha-2) and 32-bit ASN match criteria
	// with optional exclusion flags (`source-country-excluded`, etc.).
	SourceCountries            []string
	DestinationCountries       []string
	SourceCountryExcluded      bool
	DestinationCountryExcluded bool
	SourceASNs                 []uint32
	DestinationASNs            []uint32
	SourceASNExcluded          bool
	DestinationASNExcluded     bool
	UnknownCountries           []string
	UnknownASNs                []string
}

// IsWildcardZone reports whether a Junos GLOBAL-policy zone-scope token names
// every zone (the all-zones wildcard). Two spellings are equivalent: the empty
// string (an omitted `match from-zone`/`to-zone`, the historical unscoped
// global) AND the explicit reserved token "any" (the idiomatic Junos wildcard).
//
// This is the single source of truth for the wildcard-scope test. It mirrors
// the runtime build_global_zone_scope (userspace-dp/src/policy.rs), which maps
// BOTH "" and "any" to GlobalZoneScope::Any, and it is shared by
// GlobalPolicyAppliesToZone here and by the policymatch helpers
// (globalScopeSetMatches, GlobalPolicyAppliesToZonePair) so the display/audit
// surfaces cannot drift from the runtime — the exact drift that hid
// explicit-"any" globals from zone-detail (#3680, was: only "" treated as
// wildcard here while policymatch + the runtime also honoured "any").
//
// Note: this is the GLOBAL-policy scope wildcard. The zone-PAIR wildcard tiers
// (#3090, policymatch from/to-any) deliberately treat ONLY the explicit "any"
// as a wildcard — an empty zone-pair zone is not meaningful there — so those
// sites do not use this helper.
func IsWildcardZone(s string) bool {
	return s == "" || s == "any"
}

// IsWildcardZoneSet reports whether a GLOBAL-policy zone SCOPE SET (#4626 M03)
// names every zone. The empty slice (an omitted `match from-zone`/`to-zone`,
// the historical unscoped global) is the all-zones wildcard, and so is any set
// that contains the reserved token "any". The strict commit gate rejects a set
// that mixes "any" with concrete zones (redundant + ambiguous), so a clean
// commit only ever produces the empty set, exactly ["any"], or an all-concrete
// list; the contains-"any" collapse here is the tolerant/corrupt-snapshot
// backstop (a mixed set from a bad HA peer or hand-built snapshot still degrades
// safely to all-zones on both planes). This is the set-level SSOT for the
// wildcard test, mirroring the runtime build_global_zone_scope
// (userspace-dp/src/policy.rs), which maps an empty list or any "any" element to
// GlobalZoneScope::Any.
func IsWildcardZoneSet(zs []string) bool {
	return len(zs) == 0 || slices.Contains(zs, "any")
}

// sortDedupZones returns a sorted, de-duplicated copy of zs with blank tokens
// dropped. It is the canonical form the compiler stamps onto a scoped-global
// zone set (#4626 M03) so display is stable and HA expansion is order-symmetric;
// a nil/empty input returns nil (the all-zones wildcard).
func sortDedupZones(zs []string) []string {
	if len(zs) == 0 {
		return nil
	}
	out := make([]string, 0, len(zs))
	for _, z := range zs {
		if z != "" {
			out = append(out, z)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// ZoneScopeSetLabel renders a scoped-global zone SET (#4626 M03) for display: a
// wildcard set (empty or containing "any") prints as the idiomatic Junos "any";
// a concrete set prints its sorted-unique members space-joined ("dmz trust").
// It is the display SSOT so no surface open-codes its own join/wildcard rule.
func ZoneScopeSetLabel(zs []string) string {
	if IsWildcardZoneSet(zs) {
		return "any"
	}
	return strings.Join(sortDedupZones(zs), " ")
}

// ScopeLabelOr renders a scoped-global zone SET for a display surface that uses
// a placeholder for the UNSCOPED (all-zones) case — e.g. the "*" hit-count
// columns or the "junos-global" detail zones. An empty set (unscoped global)
// yields the caller's placeholder; a non-empty set yields its canonical
// ZoneScopeSetLabel (an explicit `["any"]` still renders "any", concrete zones
// render their sorted join). This preserves the pre-#4626 per-site behaviour
// where `FromZone != ""` swapped the placeholder for the scope value (#4626 M03).
func ScopeLabelOr(zs []string, placeholder string) string {
	if len(zs) == 0 {
		return placeholder
	}
	return ZoneScopeSetLabel(zs)
}

// ScopeSingular returns the first element of a scoped-global zone SET, or ""
// for an unscoped (empty) set. It is the value stamped onto the SINGULAR wire /
// proto / REST fields (#4626 A8) for rolling-upgrade safety: an old helper /
// client that only reads the singular field sees the first zone (a safe
// single-zone degradation), while a new reader prefers the plural field with the
// complete set. For a one-element set this is the zone itself, keeping the
// pre-#4626 singular value bit-identical.
func ScopeSingular(zs []string) string {
	if len(zs) == 0 {
		return ""
	}
	return zs[0]
}

// IsHostToZoneScope reports whether a global policy's TO-zone scope set (#4626
// M03) is the reserved host-inbound scope — exactly the single token
// "junos-host". The strict commit gate rejects a to-zone list that mixes
// junos-host with any other token, so a host-inbound global has ToZones ==
// ["junos-host"] exactly and a transit global never contains junos-host. This
// predicate replaces the pre-#4626 `ToZone == "junos-host"` string test.
func IsHostToZoneScope(zs []string) bool {
	return len(zs) == 1 && zs[0] == "junos-host"
}

// GlobalPolicyAppliesToZone reports whether a global policy with the given
// match context can affect security zone `zone` — i.e. the global's from- or
// to-zone scope can place `zone` on either side of an evaluated zone pair. An
// empty or explicit-"any" FromZone/ToZone is the "any zone" wildcard (#3148
// unscoped global, or #3680 idiomatic-Junos explicit any).
//
// It mirrors the runtime AND-combined GlobalZoneScope match in the userspace
// dataplane (userspace-dp/src/policy.rs: a global matches a packet iff its
// from-scope matches the packet's from-zone AND its to-scope matches the
// packet's to-zone): `zone` is a possible SOURCE when the from-scope is
// any-or-`zone`, and a possible DESTINATION when the to-scope is any-or-`zone`.
// Either possibility means the global can permit/deny some traffic that
// involves `zone`, so it belongs in that zone's audit.
//
// Used by the zone-detail policy summary (#3658) to list the global tier the
// runtime evaluates after zone-pair rules. Callers filter nil policies first.
func GlobalPolicyAppliesToZone(m PolicyMatch, zone string) bool {
	asSource := IsWildcardZoneSet(m.FromZones) || slices.Contains(m.FromZones, zone)
	asDest := IsWildcardZoneSet(m.ToZones) || slices.Contains(m.ToZones, zone)
	return asSource || asDest
}

// PolicyAction is the action to take when a policy matches.
type PolicyAction int

const (
	PolicyPermit PolicyAction = iota
	PolicyDeny
	PolicyReject
)

// PolicyLog configures session logging for a policy.
type PolicyLog struct {
	SessionInit  bool
	SessionClose bool
}

// SessionLogModes returns the enabled session-log trigger tokens in Junos
// display order: "at-create" when SessionInit is set (log at session start)
// and "at-close" when SessionClose is set (log at session teardown). A nil
// receiver, or a log block with neither trigger enabled, returns nil so a
// caller can gate the "Session log:" line on len()>0.
//
// This is the single source of truth for the session-log display token set
// shared by the local CLI detail renderer and the gRPC text detail renderer
// (#3667), so the two surfaces cannot drift on the at-create/at-close labels.
func (l *PolicyLog) SessionLogModes() []string {
	if l == nil {
		return nil
	}
	var modes []string
	if l.SessionInit {
		modes = append(modes, "at-create")
	}
	if l.SessionClose {
		modes = append(modes, "at-close")
	}
	return modes
}

// NATConfig holds NAT configuration.
type NATConfig struct {
	Source               []*NATRuleSet
	SourcePools          map[string]*NATPool // named source NAT pools
	AddressPersistent    bool                // source { address-persistent; }
	Destination          *DestinationNATConfig
	Static               []*StaticNATRuleSet
	NAT64                []*NAT64RuleSet
	NATv6v4              *NATv6v4Config // natv6v4 options
	PoolUtilizationAlarm *PoolUtilizationAlarmConfig
	ProxyARP             []*ProxyARPEntry
	PCP                  *PCPConfig // security nat pcp (RFC 6887 PCP v2 server, #19582)
	// poolAlarmClearExplicit tracks whether any `source` / `nat` block
	// explicitly authored `clear-threshold` (#18771), so a later sibling
	// `nat {}` block never overwrites an explicit (or invalid #2079) clear
	// threshold with the #4077 raise-only hysteresis default.
	poolAlarmClearExplicit bool
	// SourceInterfacePortOverloadingOff records `security nat source interface
	// port-overloading off` (#4291). Junos `off` disables source-port reuse
	// across destinations (a src-port-uniqueness hardening posture). xpf accepts
	// and records it but does NOT enforce it — source-port overloading is always
	// on in the SNAT allocator — so `off` hardens nothing. An accept-with-
	// advisory (ValidateConfig) surfaces the false-hardening. Enforcement is a
	// userspace-dp SNAT-allocator follow-up.
	SourceInterfacePortOverloadingOff bool
}

// ProxyARPEntry configures proxy ARP responses for NAT addresses.
type ProxyARPEntry struct {
	Interface string
	// Addresses is the fully-expanded SINGLE-HOST prefix set the installer
	// programs: /32 for IPv4, /128 for IPv6, one kernel NTF_PROXY neighbour
	// each. A `address <low> to <high>` range and (since #6559) a multi-host
	// `address <prefix>` are both expanded here, in the compiler, so this field
	// and pkg/dataplane/proxyarp.go agree on what "an address" is.
	//
	// One exception, deliberately: a prefix whose host count exceeds
	// proxyARPMaxExpandedHosts is left AUTHORED so
	// validateProxyARPAddressesStrict can reject it (strict) or warn (tolerant,
	// #1960). On that tolerant path the installed set is byte-identical to
	// pre-#6559 — one entry for the address as authored.
	Addresses []string
	// MalformedRangeSpecs records every proxy-arp `address` STATEMENT on this
	// interface whose token stream still carried the `to` range keyword after
	// neither well-formed range shape consumed it (#6714). Two things reach it:
	// a genuinely broken range (`address [ to 192.0.2.1 ]`, `address 192.0.2.1
	// to`), and a LIST that MIXES discrete addresses with a range
	// (`address [ 192.0.2.1 192.0.2.2 to 192.0.2.9 ]`), which is not authorable
	// Junos — the leaf takes one address/prefix, one `<low> to <high>` range, or
	// a bracketed list of plain addresses, never a mixture.
	//
	// Both compile to what MASTER installed: proxyARPAddressValues falls back to
	// the single-value read for such a statement (#6673 pinned that against
	// origin/master through the installer's own netip.ParsePrefix gate), so the
	// dataplane answers ARP for exactly the addresses it did before. What was
	// missing was any signal that the rest of the statement had been discarded:
	// `show configuration` rendered the whole list back and the compiler
	// installed one address of it. This field is that signal —
	// validateProxyARPAddressesStrict hard-rejects at commit and the call site
	// downgrades to a warning on the tolerant load / peer-sync path (#1960
	// no-brick), so an already-persisted config still boots with the identical
	// installed set.
	//
	// `json:"-"`: a compile-time diagnostic artifact recomputed on every
	// compile. It does not cross the wire to the Rust helper and must not leak
	// into configstore.ExportJSON's dump of the compiled *config.Config —
	// mirrors NATPool.PortRangeInvalidSpec.
	// OversizedRangeSpecs records `address <low> to <high>` statements whose
	// inclusive size exceeds expandAddressRange's 256-address cap (#8814).
	//
	// Identical defect to NATPool.OversizedAddressRanges, reached through the
	// OTHER caller of expandAddressRange, and measured rather than assumed to be
	// the same: on master a 257-address proxy-arp range FAILED TO LOAD under
	// CompileConfigLenient exactly as the pool case did, because both propagate
	// the same compiler error through a chain that carries no compileOpts.
	//
	// It follows the treatment this struct already gives an over-cap PREFIX
	// (proxyARPMaxExpandedHosts, #6559): the compiler declines to expand and
	// leaves the gate to decide severity. The difference is that a prefix has a
	// meaningful authored form to install and a RANGE does not, so nothing is
	// installed for the statement -- fail closed, no ARP/ND answered for
	// addresses the compiler could not enumerate.
	OversizedRangeSpecs []string `json:"-"`
	// InvalidRangeSpecs records `address <low> to <high>` statements
	// expandAddressRange rejected for a reason other than size (#15674):
	// a non-host prefix length, a malformed endpoint, a family mismatch,
	// or a reversed range. Strict rejects; lenient warns and installs
	// nothing for the statement.
	InvalidRangeSpecs []string `json:"-"`

	MalformedRangeSpecs []string `json:"-"`
}

// PoolUtilizationAlarmConfig configures NAT pool utilization alarms.
type PoolUtilizationAlarmConfig struct {
	RaiseThreshold int
	ClearThreshold int
}

// NATv6v4Config holds NAT64 v6-to-v4 translation options.
type NATv6v4Config struct {
	NoV6FragHeader bool // no-v6-frag-header: omit IPv6 fragment header in translated packets
}

// PCPConfig holds `security nat pcp` configuration for the RFC 6887 PCP v2
// server (#19582). Presence of the `pcp` stanza enables the server unless
// `Disable` is set.
type PCPConfig struct {
	Enabled            bool
	Disable            bool
	ListenPort         int      // default 5351
	ListenInterfaces   []string // `listen-interface` values
	ListenVRFs         []string // `listen-vrf` values
	MinLifetime        int      // seconds (default 120)
	MaxLifetime        int      // seconds (default 86400)
	AllowThirdParty    bool     // default false; gated by ThirdPartyPrefixes
	ThirdPartyPrefixes []string // `third-party-allowed-prefix` CIDRs
	AllowPeer          bool     // default true unless `disable-peer` is set
	DisablePeer        bool
	MaxMappings        int  // per-subscriber cap (default 32)
	RatePerClient      int  // req/sec per client (default 4, 0=disabled)
	RatePerClientSet   bool `json:",omitempty"`
	RateGlobal         int  // req/sec global (default 2000, 0=disabled)
	RateGlobalSet      bool `json:",omitempty"`
}

// NAT64RuleSet defines NAT64 translation rules.
//
// #15678: optional ingress scoping. FromZone / FromRoutingInstance restrict
// the rule-set to traffic ingressing that zone / routing-instance ("" =
// unscoped on that axis, the pre-#15678 global behaviour). SourceAddresses
// (and, for completeness, SourceAddressNames) restrict by IPv6 source:
// `match source-address` accepts CIDRs / bare hosts and `match
// source-address-name` accepts address-book names resolved at snapshot
// build. Empty = match any source. Exactly one from axis may be set
// (zone XOR routing-instance); a mixed-kind from clause is rejected at
// strict commit (never OR-widened). Multiple values of the SAME kind
// are a legitimate list: compileNAT64 unions them into FromZones /
// FromRoutingInstances on the ONE authored rule-set (#15932 zones,
// #16049 routing-instances) — never Cartesian-expanded into
// separate snapshots, because the dataplane owns one PortAllocator
// per (prefix, pool) snapshot. #15930: `any` (or an IPv6 family
// wildcard, or `::/0`) anywhere in the source selector is an explicit
// match-any that wins over narrower entries — the snapshot builder
// lowers such a side to `::/0` and preserves any other authored
// constraint as fail-closed (never-match), never as an empty list.
type NAT64RuleSet struct {
	Name       string
	Prefix     string // well-known prefix, e.g. "64:ff9b::/96"
	SourcePool string // IPv4 source pool name for translated packets
	// FromZone is the FIRST authored zone (back-compat singular); the
	// full authored set is FromZones. "" = unscoped. #15678/#15932.
	FromZone string
	// FromZones is the full authored `from zone` list (bracket or
	// repeated), unioned by the dataplane matcher. compileNAT64 keeps
	// exactly one rule-set per authored name and stamps the whole list
	// here; validators check every member. #15932.
	FromZones []string
	// FromRoutingInstance is the FIRST authored routing-instance
	// (back-compat singular); the full authored set is
	// FromRoutingInstances. "" = unscoped. #15678/#16049.
	FromRoutingInstance string
	// FromRoutingInstances is the full authored
	// `from routing-instance` list (bracket or repeated), unioned by
	// the dataplane matcher exactly as FromZones unions zones.
	// compileNAT64 keeps exactly one rule-set per authored name and
	// stamps the whole list here; validators check every member.
	// #16049 (the RI sibling of #15932's zone union).
	FromRoutingInstances []string
	// FromRoutingInstanceDefault (#16604/#17677) records that the authored
	// `from routing-instance default` was the master-instance alias because
	// no instance named `default` is declared (lowered to "" above), not an
	// absent scope or a named-instance scope. Snapshot builders stamp
	// NATDefaultRoutingInstanceWire so the dataplane matches main traffic only.
	FromRoutingInstanceDefault bool
	// SourceAddresses is the full `match source-address` list (CIDRs or bare
	// IPv6 hosts). Empty = match any source. #15678.
	SourceAddresses []string
	// SourceAddressNames is the full `match source-address-name` list
	// (address-book names resolved at snapshot build). #15678.
	SourceAddressNames []string
	// SourceAddress is the first configured `match source-address` value,
	// retained for back-compat; prefer SourceAddresses.
	SourceAddress string
	// SourceAddressName is the first configured `match source-address-name`
	// value, retained for back-compat.
	SourceAddressName string
}

// StaticNATRuleSet is a set of static 1:1 NAT rules bound to a from scope.
// Junos static NAT has only a `from` clause (no `to`). The scope is one of
// zone | interface | routing-instance (#3096); exactly one of FromZone /
// FromInterface / FromRoutingInstance is non-empty for a scoped rule-set, and
// all three empty means match-any (global). The compiler Cartesian-expands a
// bracket list of scope values into one StaticNATRuleSet per value.
type StaticNATRuleSet struct {
	Name     string
	FromZone string
	// FromInterface scopes the rule-set to traffic ingressing this logical
	// interface (config name, e.g. "ge-0/0/1.0"). "" = unscoped. #3096.
	FromInterface string
	// FromRoutingInstance scopes the rule-set to traffic in this routing
	// instance / VRF. "" = the default instance / unscoped. #3096.
	FromRoutingInstance string
	// FromRoutingInstanceDefault (#16604/#17677): the authored
	// `from routing-instance default` master alias when no instance named
	// `default` is declared, lowered to "". See NAT64RuleSet field.
	FromRoutingInstanceDefault bool
	Rules                      []*StaticNATRule
}

// DestinationNATConfig holds destination NAT pools and rule sets.
type DestinationNATConfig struct {
	Pools    map[string]*NATPool
	RuleSets []*NATRuleSet
}

// NATRuleSet is a set of NAT rules bound to a from/to scope pair. Each scope
// side is one of zone | interface | routing-instance (Junos #3096); within a
// side exactly one of the *Zone / *Interface / *RoutingInstance fields is
// non-empty for a scoped rule-set, and all-empty means match-any (global) on
// that side. The compiler Cartesian-expands a bracket list of scope values
// into one NATRuleSet per (from-scope, to-scope) pair, mirroring the existing
// from-zone × to-zone expansion.
type NATRuleSet struct {
	Name     string
	FromZone string
	ToZone   string
	// FromInterface / ToInterface scope the rule-set to traffic
	// ingressing / egressing this logical interface (config name, e.g.
	// "ge-0/0/1.0"). "" = unscoped on that side. #3096.
	FromInterface string
	ToInterface   string
	// FromRoutingInstance / ToRoutingInstance scope the rule-set to traffic
	// in this routing instance / VRF on ingress / egress. "" = the default
	// instance / unscoped. #3096.
	FromRoutingInstance string
	ToRoutingInstance   string
	// FromRoutingInstanceDefault / ToRoutingInstanceDefault (#16604/#17677):
	// the authored `routing-instance default` master alias on that side
	// when no instance named `default` is declared, lowered to "".
	// See NAT64RuleSet.FromRoutingInstanceDefault.
	FromRoutingInstanceDefault bool
	ToRoutingInstanceDefault   bool
	Rules                      []*NATRule
	// These private flags record compiler-injected match-any defaults only
	// for absent from/to clauses. Present-but-empty clauses are rejected
	// before typed compilation. The markers are intentionally not serialized;
	// losing a marker on an unscoped side fails closed at the dataplane gate.
	fromUnscopedStamped bool
	toUnscopedStamped   bool
}

// HasNATFromScopeStamp reports whether the from side has a non-empty scope
// field or the compiler-stamped match-any default for an absent from clause.
func (rs *NATRuleSet) HasNATFromScopeStamp() bool {
	if rs == nil {
		return false
	}
	return rs.FromZone != "" || rs.FromInterface != "" ||
		rs.FromRoutingInstance != "" || rs.FromRoutingInstanceDefault || rs.fromUnscopedStamped
}

// HasNATToScopeStamp reports whether the to side has a non-empty scope field
// or the compiler-stamped match-any default for an absent to clause.
func (rs *NATRuleSet) HasNATToScopeStamp() bool {
	if rs == nil {
		return false
	}
	return rs.ToZone != "" || rs.ToInterface != "" ||
		rs.ToRoutingInstance != "" || rs.ToRoutingInstanceDefault || rs.toUnscopedStamped
}

// NATRule is a single NAT rule.
type NATRule struct {
	Name  string
	Match NATMatch
	Then  NATThen
	// thenAuthored is what ONE `then` container AUTHORED, before NATThen's
	// scalar collapsed a repeat (#7013). NATThen carries the RESOLVED action —
	// one pool name, one Off, one Interface — so by validation time a second
	// authored pool is already gone and a gate that counts modes sees one. This
	// is the occurrence state that makes the discard checkable.
	//
	// UNEXPORTED DELIBERATELY. It is compile-time diagnostic state, read only by
	// validateNATTerminalActionCardinalityStrict, and it is not part of the
	// dataplane contract. Exported, it joined the typed Config's JSON — it
	// showed up as a golden diff across 19 cases and as an unregistered column
	// in the #6812 axis sweep — and would have travelled in config-sync
	// payloads. Unexported it stays inside the compiler, where the only thing
	// that reads it lives.
	thenAuthored natThenAuthored
	// matchAuthored records that the rule AUTHORED a `match` container, as
	// opposed to omitting it entirely (#8430). The two are different
	// intentions and the compiled NATMatch cannot tell them apart: a
	// scope-only rule (`from zone trust; to zone untrust;` with no `match`)
	// deliberately translates everything in that scope and is a common,
	// legitimate shape, while `match { }` or `match { source-address; }` is an
	// operator who meant to constrain and whose constraint evaporated.
	//
	// UNEXPORTED for the same reason thenAuthored is: it is compile-time
	// diagnostic state read only by validateNATRuleMatchConstrainedStrict, it
	// is not part of the dataplane contract, and exported it would join the
	// typed Config's JSON and travel in config-sync payloads.
	matchAuthored bool
	// LenientMatchDropped marks a NAT rule the TOLERANT compile path accepted
	// only by DOWNGRADING the #8430 hard reject to a warning: the rule
	// AUTHORED a `match` container that constrains NOTHING
	// (`matchAuthored && !natMatchIsConstrained`), so the dataplane would read
	// its empty match set as UNCONSTRAINED and translate every flow reaching
	// it. The strict commit path hard-rejects such a rule, so this flag is
	// only ever set for a rule a commit would refuse; a clean
	// strict-committed rule always leaves it false.
	//
	// It is the NAT sibling of Policy.LenientContentDropped (#5575): the
	// snapshot builders carry it onto the wire
	// (SourceNATRuleSnapshot.LenientMatchDropped) and the Rust source-NAT
	// table fails such a rule CLOSED (drop + count, #9874) instead of
	// installing the catch-all translator; the destination builder skips such
	// a rule with a warning (it already publishes no entry for an empty
	// match, so that half is observability only).
	//
	// EXPORTED (unlike matchAuthored) because snapshot builders and show
	// renderers in other packages must read it. `json:"-"` keeps this
	// compile-time diagnostic out of JSON; fingerprintIgnore intentionally
	// excludes it, so fingerprint equality cannot validate this behavior.
	// Assert the marker and emitted snapshot directly.
	LenientMatchDropped bool `json:"-"`
	// UnknownMatchLeaves records `match` children the compiler does not read
	// (#9877) — e.g. a typo'd `soruce-address` beside a valid
	// `source-address`. Each NAT match switch has arms for exactly the
	// documented leaves; without a record, the unknown leaf was silently
	// dropped and the rule compiled constrained on the surviving dimensions,
	// with no operator-facing warning on the tolerant path. Recorded in
	// config order, first-seen deduped, so the warning is deterministic.
	// Read by validateNATUnknownMatchLeavesStrict (reject at strict commit,
	// warn on the tolerant path) and by the snapshot exclusion predicates
	// (fail-closed skip). Non-empty is the verdict.
	//
	// EXPORTED because snapshot builders and show surfaces in other packages
	// read the verdict. `json:"-"` keeps this compiler marker out of REST JSON.
	// ConfigFingerprint includes it: a dropped unknown match changes whether
	// the rule is installed, even though the synced AST can recompute the marker.
	UnknownMatchLeaves []string `json:"-"`
	// rulePersistentNAT records the rule-level `then source-nat pool P
	// persistent-nat ...` tail (#14626). Per-rule (never mutating the shared
	// pool) so two rules sharing one pool with different tails are detectable
	// and a rule-specific tail does not leak onto a sibling rule. Read by
	// EffectivePersistentNAT and the #14626 strict gate. Unexported: compile-
	// time state recomputed on every compile, not wire/golden content.
	rulePersistentNAT rulePersistentNATState14626
	// unknownThenLeaves records source-NAT action keywords that are not one
	// of interface/off/pool. The source-NAT compiler previously ignored those
	// children, so a typo could commit and leave the rule's translation action
	// empty or different from what the operator authored. The strict/tolerant
	// gate reports this field; the rule-level persistent-nat tail after pool
	// is now modeled (#14626) rather than merely tolerated.
	unknownThenLeaves []string
}

// NATMatch defines what traffic a NAT rule matches.
type NATMatch struct {
	SourceAddress          string   // CIDR (first address, for backward compat)
	SourceAddresses        []string // all matched source CIDRs (bracket list support)
	SourceAddressName      string   // first address-book name (backward compat)
	SourceAddressNames     []string // all matched source address-book names (#3431 bracket list / repeated)
	DestinationAddress     string   // CIDR (first address, for backward compat)
	DestinationAddresses   []string // all matched destination CIDRs (bracket list support)
	DestinationAddressName string   // first address-book name (backward compat, #3229)
	// DestinationAddressNames is every `match destination-address-name`
	// value (#3431). The scalar above keeps the first for back-compat.
	DestinationAddressNames []string
	DestinationPort         int   // primary port (first port for BPF rule)
	DestinationPorts        []int // all matched ports (for multi-port DNAT rules)
	// InvalidDestinationPorts holds raw `match destination-port` tokens that
	// did NOT parse as an integer (e.g. "http", "httpp"). The parser used to
	// silently drop them, which let an all-nonnumeric port list collapse to an
	// empty DestinationPorts and then widen to the wildcard port (#3446 H14).
	// They are preserved so validateNATMatchDestinationPortStrict can reject
	// them at commit and the snapshot builders can fail CLOSED (match nothing)
	// on the lenient load / peer-sync path.
	InvalidDestinationPorts []string
	// ReversedDestinationPortRanges holds raw `match destination-port <low> to
	// <high>` tokens where high < low (a reversed range, e.g. `4000 to 3000`).
	// The parser used to silently split such a range into its two discrete
	// endpoints ({4000, 3000}), miscompiling the operator's intended
	// contiguous range with no feedback. They are preserved so
	// validateNATMatchDestinationPortStrict can reject them at commit (#4422)
	// and downgrade to a warning on the lenient load / peer-sync path.
	ReversedDestinationPortRanges []string
	Protocol                      string   // first protocol (backward compat): "tcp", "udp", "icmp6", "gre", or "" (auto)
	Protocols                     []string // all matched protocols (#3431 bracket list / repeated, DNAT only)
	Application                   string   // first application name (backward compat), e.g. "junos-http"
	Applications                  []string // all matched application names (#3431 bracket list / repeated)
}

// natMatchValues returns the full multi-value list for a NAT match axis,
// falling back to the scalar when the plural slice is empty. The fallback
// keeps consumers correct when a NATMatch arrives without the #3431 plural
// fields populated (e.g. a config JSON-synced from an older peer that only
// carried the scalar). An empty result means "criterion absent".
func natMatchValues(list []string, scalar string) []string {
	if len(list) > 0 {
		return list
	}
	if scalar != "" {
		return []string{scalar}
	}
	return nil
}

// ApplicationList returns every `match application` value (#3431).
func (m NATMatch) ApplicationList() []string {
	return natMatchValues(m.Applications, m.Application)
}

// ProtocolList returns every `match protocol` value (#3431, DNAT only).
func (m NATMatch) ProtocolList() []string {
	return natMatchValues(m.Protocols, m.Protocol)
}

// SourceAddressNameList returns every `match source-address-name` value (#3431).
func (m NATMatch) SourceAddressNameList() []string {
	return natMatchValues(m.SourceAddressNames, m.SourceAddressName)
}

// DestinationAddressNameList returns every `match destination-address-name`
// value (#3431).
func (m NATMatch) DestinationAddressNameList() []string {
	return natMatchValues(m.DestinationAddressNames, m.DestinationAddressName)
}

// SourceAddressList returns every `match source-address` CIDR (#3431).
func (m NATMatch) SourceAddressList() []string {
	return natMatchValues(m.SourceAddresses, m.SourceAddress)
}

// DestinationAddressList returns every `match destination-address` CIDR
// (#3431).
func (m NATMatch) DestinationAddressList() []string {
	return natMatchValues(m.DestinationAddresses, m.DestinationAddress)
}

// DestinationPortList returns every `match destination-port` value,
// falling back to the scalar when the plural slice is empty. An empty
// result means "criterion absent".
func (m NATMatch) DestinationPortList() []int {
	if len(m.DestinationPorts) > 0 {
		return m.DestinationPorts
	}
	if m.DestinationPort != 0 {
		return []int{m.DestinationPort}
	}
	return nil
}

// NATThen defines the NAT translation action.
type NATThen struct {
	Type      NATType
	Interface bool   // source-nat interface mode
	PoolName  string // pool reference
	Off       bool   // source-nat / destination-nat off (no-NAT exemption, #3844)
}

// NATType is the type of NAT.
type NATType int

const (
	NATSource NATType = iota
	NATDestination
	NATStatic
)

// NATPool is a pool of addresses for NAT.
type NATPool struct {
	Name    string
	Address string // single address (DNAT compat)
	// AddressInvalidSpec preserves a multi-token destination-NAT address
	// (`address A to B`, a bracket list, or another extra-token form). The
	// dataplane wire field accepts one host only, so the strict commit gate
	// rejects this compile-time artifact and the tolerant snapshot path skips
	// the rule. `json:"-"`: it is recomputed from the ConfigTree and never
	// crosses the config wire.
	AddressInvalidSpec string   `json:"-"`
	Addresses          []string // multiple addresses (source NAT pools)
	Port               int      // optional port mapping (DNAT)
	// PortRaw is the raw DNAT pool `port` token exactly as configured
	// (empty when no `port` leaf was set). It lets the strict commit gate
	// (validateDNATPoolStrict) and the snapshot builder distinguish a
	// configured-but-invalid port (e.g. "0", "70000", "httpp" — which must
	// fail closed) from no port leaf at all (Port stays 0 = "preserve the
	// destination port", a legitimate DNAT mode). Without it a `port 0` or
	// `port httpp` collapsed to Port==0 and was indistinguishable from the
	// preserve-port default, silently no-op'ing the requested rewrite (#3450
	// M04).
	//
	// `json:"-"`: PortRaw is a compile-time parse artifact recomputed from the
	// ConfigTree on every compile. It is read only Go-side — by the commit gate
	// and the dataplane snapshot builder, both of which run against the
	// in-memory config (the builder resolves the validated port into the
	// existing DestinationNATRuleSnapshot.PoolPort wire slot). It must NEVER be
	// serialized: it does not cross the wire to the Rust helper (the helper
	// decodes the Snapshot, not config.NATPool — protocol_wire_v1.json is
	// unaffected), and it would otherwise leak into configstore.ExportJSON's
	// debug dump of the compiled *config.Config as a redundant duplicate of
	// Port. The tag keeps it out of any json.Marshal of NATPool.
	// OversizedAddressRanges records `address <low> to <high>` ranges whose
	// inclusive size exceeds the 256-address expansion cap (#8814).
	//
	// The cap is enforced during EXPANSION, in expandAddressRange, because the
	// widest legal spelling is `0.0.0.0/32 to 255.255.255.255/32` = 4294967296
	// addresses and an unbounded expansion would allocate that many strings.
	// But raising it as a compile ERROR made it fire on the LENIENT path too:
	// appendPoolAddresses is reached through compileSecurity -> compileNATSource,
	// which carries no compileOpts, so there was no seam at which to downgrade
	// it. A persisted config with an oversized range therefore FAILED TO LOAD,
	// defeating the guarantee CompileConfigLenient exists to provide -- its own
	// doc says it is there "so an upgraded node boots through".
	//
	// Recording it gives both halves: the pool loads WITHOUT the oversized range
	// on the tolerant load / peer-sync path, and validateNATPoolAddressRangeStrict
	// hard-rejects at commit / commit-check so an operator still cannot author
	// one. Same shape as PortRangeInvalidSpec below, and as
	// FirewallFilterTerm.UnknownFrom (#3307).
	//
	// The population is configs arriving by a route OTHER than commit -- a config
	// file loaded directly, a peer sync, or a node built with a different cap --
	// which is exactly what the lenient path is written for.
	// `json:"-"`: a compile-time diagnostic artifact recomputed from the
	// ConfigTree on every compile, read only Go-side by the strict gate. It must
	// never be serialized -- it does not cross the wire to the Rust helper and
	// would otherwise leak into configstore.ExportJSON's dump of the compiled
	// *config.Config. Mirrors PortRaw and ProxyARPEntry.MalformedRangeSpecs.
	OversizedAddressRanges []string `json:"-"`
	// InvalidAddressRanges records `address <low> to <high>` ranges
	// expandAddressRange rejected for a reason other than size (#15674):
	// a non-host prefix length (e.g. /24 on a range endpoint), a malformed
	// endpoint, a mixed-family pair, or a reversed range. The compiler
	// records rather than fails so CompileConfigLenient loads the pool
	// without that range; validateNATPoolAddressRangeStrict rejects at
	// commit and SourceNATPoolUnusableReason poisons a pool consisting
	// solely of such ranges. `json:"-"`: compile-time diagnostic only.
	InvalidAddressRanges []string `json:"-"`

	PortRaw  string `json:"-"`
	PortLow  int    // source pool port range low (default 1024)
	PortHigh int    // source pool port range high (default 65535)
	// PortRangeInvalidSpec records that an explicit source-pool `port [range]`
	// leaf was configured but its value violated the port invariant — a
	// non-canonical token, an endpoint outside 1..65535 (0 included), or a
	// reversed low>high range (#5457). parseSourcePoolPortRange fails closed
	// (ok=false) on such input, so the bad value is NEVER stamped into
	// PortLow/PortHigh (they keep the 1024/65535 default); this field preserves
	// the raw offending spec so validateSourceNATPoolStrict hard-rejects at
	// commit (operator-visible) and the snapshot builder (sourceNATPoolPortRange)
	// marks the pool unusable on the tolerant load / peer-sync path — never
	// silently installing the defaulted range the operator did not ask for.
	// Before #5457 the endpoints were parsed with strconv.Atoi and stamped
	// verbatim: a non-zero out-of-range/reversed range was caught downstream, but
	// a 0-valued endpoint slipped through as the "unconfigured" sentinel and
	// silently widened to the default PAT range. "" means no port leaf, or a
	// valid range. `json:"-"`: a compile-time parse artifact recomputed on every
	// compile, never serialized to the helper (like PortRaw above).
	PortRangeInvalidSpec string `json:"-"`
	// UnknownLeaves records source- or destination-NAT pool child keywords that
	// the compiler does not model. This compile-time diagnostic is consumed by
	// the corresponding strict gate and never serialized to the dataplane.
	UnknownLeaves []string `json:"-"`
	// DuplicateAddressStatements records the distinct `address` statements
	// authored for a destination-NAT pool when more than one survives
	// (#14197). A DNAT pool address is a single-host wire field: two
	// distinct `address` statements in one pool (in one block or across
	// repeated blocks, flat or hierarchical — indistinguishable at
	// compile time) previously compiled last-wins with no diagnostic: an
	// invalid first statement's AddressInvalidSpec was silently cleared
	// by a valid second one, and two valid hosts silently kept only the
	// last. Identical restatements collapse and are not recorded. This
	// records the joined authored specs so validateDNATPoolStrict rejects
	// at commit and DestinationNATRuleExcludedReason fails closed on the
	// tolerant path. `json:"-"`: compile-time artifact, never serialized
	// (like PortRaw).
	DuplicateAddressStatements string `json:"-"`
	// PortNoTranslation records the source-pool `port no-translation` modifier
	// (#3906). When true the pool translates the source ADDRESS but PRESERVES
	// the original source port (Junos 1:1 source-port behaviour) — the
	// dataplane takes the address-only path and leaves rewrite_src_port unset,
	// so the packet keeps its L4 source port. PortLow/PortHigh are irrelevant
	// in this mode. Before #3906 the token was silently dropped and the pool
	// PAT-translated the port anyway.
	PortNoTranslation bool
	// PortRandomAllocation records `port random-allocation` (#15675).
	// Junos default is random port allocation; xpf's allocator seeds a
	// random offset (pkg/dataplane/maps_nat.go), so true is a no-op and
	// false (`no-random-allocation`) is accepted-but-inert with an
	// advisory (ValidateConfig), matching the port-overloading doctrine.
	PortRandomAllocation bool
	// PortNoRandomAllocationAuthored records that `no-random-allocation`
	// was explicitly authored (vs the false default), so ValidateConfig
	// warns only for an explicit opt-out (#15675). `json:"-"` compile-time
	// marker, never serialized.
	PortNoRandomAllocationAuthored bool `json:"-"`
	// PortOverloadingFactor records the source-pool `port-overloading-factor
	// <n>` knob (#4291, enforced in userspace-dp since #19581). Scales the
	// concurrent translations a single external port may serve across distinct
	// remote endpoints (1..32; 0 = unset/default).
	PortOverloadingFactor int
	// RoutingInstance records the source / destination NAT pool `routing-
	// instance <ri>` translation-TARGET routing instance (#4292; enforced for
	// source pools in userspace-dp since #19581). "" = unset.
	RoutingInstance string
	// ExcludeAddresses records prefixes/addresses excluded from a source NAT
	// pool (`exclude <prefix>` or `address ... exclude <prefix>`, #19581).
	ExcludeAddresses []string `json:",omitempty"`
	PersistentNAT    *PersistentNATConfig
	Deterministic    *DeterministicNATConfig
	// BlockAllocation configures dynamic Port Block Allocation (PBA, RFC 6888)
	// under `security nat source pool <name> port block-allocation` (#19581).
	BlockAllocation *PortBlockAllocationConfig `json:",omitempty"`
}

// PortBlockAllocationConfig configures dynamic Port Block Allocation (PBA,
// RFC 6888) on a source NAT pool (#19581).
type PortBlockAllocationConfig struct {
	BlockSize             int    `json:",omitempty"` // ports per block (default 64)
	MaximumBlocksPerHost  int    `json:",omitempty"` // max concurrent blocks per subscriber (default 8)
	ActiveBlockTimeout    int    `json:",omitempty"` // active/idle block recycling timeout in seconds (0 = disabled)
	BlockHoldDown         int    `json:",omitempty"` // quarantine seconds before reassigning a released block (default 120)
	BlockHoldDownExplicit bool   `json:"-"`          // distinguishes explicit 0 from unset default
	InvalidSpec           string `json:"-"`          // first non-numeric or out-of-range block-allocation leaf (#19581)
}

// PersistentNATPermit selects the remote-endpoint scope of a persistent
// NAT binding (Junos `persistent-nat permit`, #2823). It replaces the
// pre-#2823 binary PermitAnyRemoteHost bool with the full three-way enum.
type PersistentNATPermit string

const (
	// PersistentNATPermitAnyRemoteHost: any external host reuses the
	// binding. The lease is keyed by the local source tuple only (no
	// remote endpoint in the key). Junos `permit any-remote-host`.
	PersistentNATPermitAnyRemoteHost PersistentNATPermit = "any-remote-host"
	// PersistentNATPermitTargetHost: scoped to the original remote HOST.
	// The lease is keyed by the source tuple + remote destination IP only
	// (the remote PORT is dropped), so a new flow to a NEW remote port on
	// the SAME host reuses the binding. Junos `permit target-host`.
	PersistentNATPermitTargetHost PersistentNATPermit = "target-host"
	// PersistentNATPermitTargetHostPort: scoped to the original remote
	// host:PORT. The lease is keyed by the source tuple + remote
	// destination IP + destination port, so a new remote port keys to a
	// distinct lease. Junos `permit target-host-port`. This is the
	// pre-#2823 false-flag behavior and the default when `persistent-nat`
	// is configured without an explicit `permit` (preserves #2819).
	PersistentNATPermitTargetHostPort PersistentNATPermit = "target-host-port"
)

// PersistentNATConfig configures persistent NAT bindings for a pool.
type PersistentNATConfig struct {
	// Permit is the remote-host reuse scope. The default (when
	// `persistent-nat` is configured with no `permit`) is
	// PersistentNATPermitTargetHostPort, matching the pre-#2823 binary
	// model's false-flag (dst_ip, dst_port) keying so existing configs are
	// byte-identical. #2823.
	Permit            PersistentNATPermit
	InactivityTimeout int // seconds (default 300)
}

// DeterministicNATConfig configures CGNAT deterministic port allocation.
type DeterministicNATConfig struct {
	BlockSize   int    // port block size per subscriber (e.g. 2016)
	HostAddress string // subscriber CIDR (e.g. "100.64.0.0/22")
}

// StaticNATRule is a 1:1 bidirectional NAT rule.
type StaticNATRule struct {
	Name  string
	Match string // destination-address (external/public IP)
	// MatchAddresses is the FULL `match destination-address` list as authored
	// (#6659). The compiler previously read this leaf with nodeVal, so a
	// bracket / block list silently kept only the first prefix — and, worse,
	// the dropped values never reached ValidateIPPrefix, so a MALFORMED prefix
	// in any slot but the first committed clean (a validation fail-open).
	//
	// Match still carries the value the LAST authored statement selected — the
	// nodeVal assignment runs once per child, so the last `match
	// destination-address` node wins, and within a bracketed list that node's
	// FIRST value. It is therefore not in general MatchAddresses[0] nor
	// MatchAddresses[len-1]: for `sibling then bracket` the three differ.
	// Match is what the dataplane snapshot
	// lowers to (ExternalIP is a single address in the Rust static_nat table),
	// so a rule with more than one prefix has no representable meaning today.
	// validateStaticNATMatchAddressesStrict therefore REJECTS a multi-valued
	// list at commit rather than letting it silently collapse to the first.
	//
	// #6674 RATIFIED that rejection as the permanent contract. A static-NAT
	// rule is a 1:1 mapping: ONE `match destination-address` against ONE
	// `then static-nat prefix` (Then, below). N external prefixes against one
	// internal prefix names no target, so fanning the rule into N rows would
	// have to invent a pairing rule Junos does not define — and `rule R1` /
	// `rule R2` already expresses the intent exactly. The `multi: true` on the
	// schema leaf is an xpf over-advertisement of the grammar, not a promise.
	//
	// #6673: read with multiLeafAuthoredValues, which KEEPS empty values, so this
	// list always contains what Match selected; an empty entry is a selection, not
	// a second prefix. Rationale: compileNATStatic and docs/config-schema.md.
	MatchAddresses []string
	// SourceAddress is the FIRST configured `match source-address` value,
	// retained for back-compat (e.g. "::/0" for NAT64). Prefer
	// SourceAddresses for the full bracket/repeated list — SourceAddress
	// drops every entry after the first (#3435 M02).
	SourceAddress string
	// SourceAddresses is the full `match source-address` list (#3435). Junos
	// static NAT `match source-address <prefix>` restricts which client
	// source IPs the 1:1/DNAT translation applies to. Before #3435 the value
	// was stored as a single scalar (dropping list tail, M02) AND never
	// carried into the dataplane snapshot (the rule installed as an
	// all-source mapping, a fail-open exposure, H01). The first element is
	// mirrored into SourceAddress for back-compat. Empty = match any source.
	SourceAddresses []string
	// Then is the static-nat prefix (internal/private IP). The Junos NAT64
	// keyword `then static-nat inet` records the sentinel "inet" here, but it
	// is REJECTED at strict commit (validateStaticNATInetTargetStrict, #5859):
	// no dataplane lowering exists and emitting the literal "inet" into the
	// static_nat address slot left the rule silently inert. Lenient load /
	// peer-sync downgrades to a warning and the snapshot builder drops the rule
	// (fail-closed). The supported IPv6->IPv4 path is `security nat nat64`.
	Then string
	// ThenPrefixName is the raw `then static-nat prefix-name <name>` reference
	// (#4290). Junos static NAT `prefix-name` names a global address-book entry
	// whose literal prefix is the 1:1 translation target — the named twin of
	// `then static-nat prefix <ip>`. The compiler records the raw name here and
	// resolveStaticNATThenPrefixNames (run post-address-book-fold) resolves it
	// into Then. Before #4290 the target keyword fell through the then switch,
	// leaving Then=="" — the rule committed with an EMPTY translation target
	// (silent broken static NAT). An unresolvable reference is rejected at
	// strict commit (validateStaticNATThenTargetStrict); lenient load / peer-
	// sync downgrades to a warning (#1960) and the dataplane fails closed (the
	// empty prefix does not parse as an IP → no translation installed).
	ThenPrefixName string
	// ThenRoutingInstance is the raw `then static-nat {inet|prefix <ip>}
	// routing-instance <ri>` translation-TARGET routing instance (#4292). It is
	// distinct from the rule-set `from` SCOPE routing-instance (#3096): the
	// scope selects which ingress traffic the rule matches, the target RI would
	// place the TRANSLATED packet in a different routing table (cross-VRF NAT).
	// Recorded so the accepted-but-unenforced advisory (ValidateConfig) can
	// surface it; the dataplane does not yet route the post-translation packet
	// against a non-ingress table, so the token is otherwise silently dropped.
	ThenRoutingInstance string
	IsNPTv6             bool // true if this is an nptv6-prefix rule (RFC 6296)
	// MatchDestinationPort is the external (pre-translation) destination
	// port the inbound packet must carry for this rule to apply (Junos
	// `match destination-port`). 0 = match any port (whole-address 1:1,
	// the legacy behaviour). #2491.
	MatchDestinationPort int
	// InvalidDestinationPorts holds raw `match destination-port` tokens that
	// did NOT parse as an integer. The parser preserves them so strict commit
	// validation can reject the authored token by name and the lenient
	// snapshot builder can fail closed instead of treating the parse failure
	// as the legitimate port-0 whole-address wildcard (#9988).
	InvalidDestinationPorts []string `json:"-"`
	// MappedPort is the internal (post-translation) destination port the
	// 1:1 host receives (Junos `then static-nat prefix <ip> mapped-port
	// <port>`). 0 = no port translation (whole-address 1:1). When set, the
	// inbound DNAT rewrites the destination port to this value and the
	// outbound return SNAT un-translates it back to MatchDestinationPort.
	// #2491.
	MappedPort int
	// MappedPortRaw records the raw `then static-nat prefix <ip> mapped-port
	// <token>` value as authored ("" when the keyword is absent OR present
	// with no operand). The token rides inside the children:nil static-nat
	// leaf and bypasses the schema value validator; MappedPortRaw lets the
	// strict gate name the offending token when the parsed MappedPort is not
	// a valid 1-65535 port. Compile-only (`json:"-"`): it is a Go-internal
	// diagnostic artifact and must NOT cross the control-socket / REST /
	// ConfigSnapshot wire — the Rust dataplane reads only MappedPort.
	MappedPortRaw string `json:"-"`
	// MappedPortPresent is true whenever a `then static-nat mapped-port`
	// keyword appears, EVEN with no operand or an empty/zero/garbage operand.
	// It is the explicit presence signal that breaks the sentinel collision
	// the string/int fields alone could not: MappedPort==0 means BOTH "absent"
	// and "present-but-malformed" (non-numeric, empty, bare, or the literal
	// "0"), and MappedPortRaw=="" means BOTH "absent" and "present-but-empty".
	// The strict gate (validateNATHostMaskStrict, C179-038) rejects a PRESENT
	// mapped-port whose parsed value is not a valid 1-65535 port; an ABSENT
	// mapped-port (Present==false) is never rejected. Compile-only (`json:"-"`)
	// — it is never serialized, so the dataplane never sees it and the lenient
	// load / peer-sync path (#1960 no-brick) keeps MappedPort==0 (plain 1:1,
	// no bogus port).
	MappedPortPresent bool `json:"-"`
	// ThenTargetCount is how many mutually-exclusive translation TARGETS the
	// winning `then {}` block declares (prefix / prefix-name / nptv6-prefix /
	// inet), counted from the AST during compile by staticNATThenTargetCount
	// (#6483). A well-formed rule declares EXACTLY ONE. Because prefix / inet /
	// nptv6-prefix all land in the shared Then field (a later target overwrites an
	// earlier one), the final field state cannot reveal a multi-target rule; this
	// count, taken before the fields collapse, can. validateStaticNATSingleTarget-
	// Strict rejects a rule with >1 (both a prefix AND a prefix-name, an inet
	// sibling plus a prefix sibling, two prefixes, …) — invalid Junos the compiler
	// otherwise silently accepted by honoring one target and dropping the rest,
	// which also let a malformed mapped-port on a dropped target slip through (the
	// #6479/C179-038 residual). A zero-target rule is the empty-target gate's
	// domain (#4290); this gates only the >1 case. Compile-only (`json:"-"`):
	// derived state recomputed on every compile (last `then` block wins, #3850),
	// never serialized to the dataplane / peer-sync wire.
	ThenTargetCount int `json:"-"`
	// UnknownMatchLeaves records `match` children the compiler does not read
	// (#9877) — the static twin of NATRule.UnknownMatchLeaves. The static
	// match switch has arms for exactly destination-address, source-address
	// and destination-port; anything else (a typo'd leaf beside a valid one)
	// was silently dropped on the tolerant path. NPTv6 rules record here
	// too: the match loop runs before then-parsing sets IsNPTv6, and a
	// typo'd `soruce-address` would otherwise evade the #5818 scope drop and
	// install a zone-wide NPTv6 rewrite. Same contract as the NATRule field:
	// config order, first-seen deduped, exported for the cross-package
	// builders/renderers, `json:"-"` as compile-time diagnostic state.
	UnknownMatchLeaves []string `json:"-"`
}

// LimitSessionScreen configures per-IP session limiting.
type LimitSessionScreen struct {
	SourceIPBased          int  // max sessions per source IP, 0 = inherit global default (4096 unless overridden)
	SourceIPBasedUnlimited bool `json:",omitempty"` // explicit per-profile opt-out from the default source quota (#19317)
	DestinationIPBased     int  // max sessions per destination IP, 0 = disabled
}

// ScreenProfile defines IDS screening options.
type ScreenProfile struct {
	Name         string
	ICMP         ICMPScreen
	IP           IPScreen
	TCP          TCPScreen
	UDP          UDPScreen
	LimitSession LimitSessionScreen

	// AlarmWithoutDrop is the Junos `alarm-without-drop` ids-option: a
	// profile-wide audit/log-only mode. When set, every check in this
	// screen profile that would otherwise DROP a packet instead raises a
	// log-only ALARM event (the same reason string a drop would emit) and
	// FORWARDS the packet. It is the standard vSRX threshold-tuning posture
	// (observe the attack under live traffic without impacting forwarding).
	// It applies to ALL ids-options in the profile, including the
	// rate-based flood / SYN-cookie checks. Default false = today's
	// drop-on-trip behavior.
	AlarmWithoutDrop bool

	// BadNumeric records screen numeric leaves whose explicitly-provided value
	// failed to parse as a positive integer (#3317). compileScreen previously
	// swallowed the strconv.Atoi error and fell back to a Junos default or to
	// zero/disabled — a typo'd threshold silently disabled or weakened the
	// protection (fail-open). validateScreenNumericStrict reads this to reject
	// the commit fail-closed instead of silently defaulting. Each entry names
	// the screen leaf path and the offending value.
	BadNumeric []ScreenBadNumeric
	// MissingValue records screen numeric leaves that were AUTHORED
	// without a value (#16571): the leaf keyword is present (possibly as
	// the `threshold` sub-leaf of a flood/scan/sweep check, or directly as
	// a syn-flood sub-threshold / limit-session cap) but carries no
	// number. It is distinct from an UNSET leaf (no leaf authored at
	// all), which legitimately arms the Junos default (#3230) for
	// flood/scan/sweep or stays disabled for syn-flood subfields and
	// limit-session (#15269). validateScreenMissingValueStrict rejects
	// these at strict commit; the tolerant path warns. Each entry is the
	// full `<family> <leaf>` path, same spelling as BadNumeric paths.
	MissingValue []string
	// UnknownLeaves records screen leaves the dataplane does NOT support
	// (#3318). The screen schema subtrees are open and compileScreen switched
	// only on known child names with no default case, so a misspelled or
	// unsupported leaf committed cleanly and was silently dropped — the operator
	// believed a control was enabled when it was absent. validateScreenUnknownStrict
	// reads this to reject the commit fail-closed. Each entry is the full
	// `<family> <leaf>` path under the ids-option.
	UnknownLeaves []string

	// BadNumericUnresolved marks a profile that carries a BadNumeric entry
	// for a leaf with no Junos default to fall back to (#16006): the
	// limit-session source/destination-ip-based caps. (The syn-flood
	// subfields do carry Junos defaults and are repaired in compileScreen
	// instead, so they never set this flag.) On the
	// tolerant load / peer-sync path such a leaf would otherwise compile
	// to 0/disabled behind a warning only, silently dropping a configured
	// protection while the rest of the profile (including the aggregate
	// syn-flood gate) stayed armed. The snapshot builder treats a marked
	// profile as unresolved — it publishes no screens entry for zones
	// referencing it and routes those zones through the missing-profile
	// (conservative-default) path instead — so the tolerant leg keeps the
	// threshold-free malformed-packet floor and loses every configured
	// threshold, exactly like an undefined profile (#7168). Strict commit
	// already rejects the bad value (#3317); this flag only changes the
	// tolerant disposition. Compile-only (`json:"-"`): derived from
	// BadNumeric on every compile, never persisted.
	BadNumericUnresolved bool `json:"-"`
}

// ScreenBadNumeric records a screen numeric leaf whose explicitly-provided value
// did not parse as a positive integer (#3317): the full leaf path (e.g.
// "tcp syn-flood attack-threshold") and the raw offending value.
type ScreenBadNumeric struct {
	Path  string
	Value string
}

// ICMPScreen configures ICMP screening.
type ICMPScreen struct {
	PingDeath      bool
	Fragment       bool
	FloodThreshold int
}

// IPScreen configures IP screening.
type IPScreen struct {
	SourceRouteOption bool
	TearDrop          bool
	IPSweepThreshold  int // #4114 Junos detection WINDOW in microseconds (fixed count 10); 0 = disabled
}

// TCPScreen configures TCP screening.
type TCPScreen struct {
	SynFlood          *SynFloodConfig
	Land              bool
	WinNuke           bool
	SynFrag           bool
	SynFin            bool
	NoFlag            bool
	FinNoAck          bool
	PortScanThreshold int // #4114 Junos detection WINDOW in microseconds (fixed count 10); 0 = disabled
}

// UDPScreen configures UDP screening.
type UDPScreen struct {
	FloodThreshold int
}

// SynFloodConfig configures SYN flood protection thresholds.
type SynFloodConfig struct {
	AlarmThreshold       int
	AttackThreshold      int
	SourceThreshold      int
	DestinationThreshold int
	Timeout              int
}

// AddressBook holds named addresses and address sets.
type AddressBook struct {
	// Description is the book-level Junos `description` (#15672), for the
	// global book, a zone-local book, or a named book.
	Description string
	Addresses   map[string]*Address
	AddressSets map[string]*AddressSet
	// AttachedBookName / AttachedBookConflict are compile-time
	// bookkeeping for the named-book fold (#15672), never persisted.
	// AttachedBookName names the named book attached to a zone-local
	// book; AttachedBookConflict marks a zone whose attachment is
	// ambiguous (two attached books, or attached + inline book).
	AttachedBookName     string `json:"-"`
	AttachedBookConflict bool   `json:"-"`
	// UnknownBookEntries records unsupported direct children so compilation can
	// reject commits and tolerant loads can warn and quarantine references.
	UnknownBookEntries []AddressBookUnknownEntry `json:"-"`
	// CollidingNames records entries the tolerant compiler must not resolve
	// because more than one definition claimed the same operator-visible name.
	// It is compiler metadata, not persisted configuration or wire state.
	CollidingNames map[string]struct{} `json:"-"`
}

// NamedAddressBook is a `security address-book <name>` book (#15672).
// Entries compile exactly like a zone-local book; AttachedZones lists the
// zones from `attach { zone <z>; }`. During compile an attached book is
// folded into each attached zone's namespace (zone-local semantics).
type NamedAddressBook struct {
	Name string
	AddressBook
	AttachedZones []string
}

type AddressBookUnknownEntry struct {
	Keyword string
	Names   []string
}

// Address is a named address entry (IP prefix).
type Address struct {
	Name        string
	Value       string // CIDR notation
	Description string // optional Junos `description` sub-stanza
	// TrailingTokens holds tokens that rode past the legitimate arity of a
	// flat-set `address <name> <prefix>` / `address <name> description
	// <text>` line (#3332). The address node is a `multi:true` leaf (so the
	// generic scalar-leaf arity gate cannot reach it) and the compiler reads
	// only the prefix / description-text slot, silently dropping anything
	// after it. validateAddressBookTrailingStrict rejects these at commit
	// (lenient downgrade on the tolerant load / peer-sync path).
	TrailingTokens []string
	// DuplicatePrefixes records every distinct prefix authored for this
	// entry when more than one distinct prefix survives compilation
	// (#14967): repeated `address <name>` definitions in one book (global
	// or zone-local), repeated bare prefix children inside one braced
	// container, or group definitions the inline definition must beat.
	// A Junos address takes exactly one prefix, so two distinct prefixes
	// are ambiguous — there is no vendor precedence to honour.
	// validateAddressBookDuplicatePrefixStrict rejects such an entry at
	// commit; on the tolerant load / peer-sync path the entry is warned
	// about and UsableValue returns "" so no resolver enforces an
	// arbitrarily chosen winner. Identical repeats (a `load merge`
	// re-stating the same prefix, flat-set re-`set`, or a group and an
	// inline definition agreeing on the prefix) collapse and are NOT
	// recorded. Compiler metadata only, never persisted.
	DuplicatePrefixes []string `json:"-"`
	// UnimplementedForms records address value tokens the compiler cannot
	// enforce: known Junos forms (`dns-name`, `wildcard-address`,
	// `range-address`) and unknown future forms (#9524/#11508). The compiler
	// accepts only parsed IP/CIDR prefixes plus the separately modeled
	// `description` attribute. Default-deny taint prevents a prefix on the same
	// entry from masking a value form neither policy nor NAT understands.
	// validateAddressUnimplementedFormsStrict rejects mixed prefix/form entries
	// at commit; UsableValue keeps every tainted entry unresolvable on tolerant
	// load / peer-sync.
	UnimplementedForms []string
	// DNSName and DNSFamily are authored `dns-name <fqdn> [family]` semantics
	// (#15673), used to select and retrieve DNS answers; they are included in
	// compiled-config JSON so consumers retain the configured name and family.
	// DNSAddresses is only the daemon's last resolver snapshot (CIDR strings),
	// refreshed periodically, and is runtime state rather than authored config.
	DNSName      string   `json:"DNSName"`
	DNSFamily    string   `json:"DNSFamily"`
	DNSAddresses []string `json:"-"`
	// DNSLookupFailed records that the latest resolution attempt FAILED
	// (resolver error) rather than returning an answer — possibly an empty
	// one. It keeps "resolver failed" distinct from "name has no addresses"
	// (#16595): on failure DNSAddresses retains the last good answer
	// (stale-while-error), so a transient outage neither poisons the policy
	// snapshot nor withdraws a junos-host program.
	DNSLookupFailed bool `json:"-"`
	// DNSUnresolved marks a dns-name populated from a cold answer cache:
	// no lookup has run for it yet, so its empty value is not a successful
	// resolution to zero addresses (#17782). A refresh clears it after either
	// a successful or failed resolver attempt.
	DNSUnresolved bool `json:"-"`
	// ExpandedPrefixes holds the native expansion of `range-address` /
	// `wildcard-address` (#15673): the minimal CIDR cover of the range
	// (#16563; at most 62 IPv4 / 254 IPv6 prefixes, no host-count cap)
	// or the single wildcard-derived CIDR. OversizedRange records a
	// range-address the cover expander rejected (malformed endpoint,
	// non-host mask, mixed family, reversed) so strict commit rejects
	// and tolerant load keeps the entry unusable without failing to
	// boot; the field name is retained from its #15673 origin.
	ExpandedPrefixes []string `json:"-"`
	OversizedRange   string   `json:"-"`
	// RangeSpec / WildcardSpec retain the authored specification
	// (#16552) so show surfaces can render what the operator
	// configured (`range-address A to B`, `wildcard-address W`)
	// alongside the enforced expansion. Compiler metadata, never
	// persisted; copied wherever ExpandedPrefixes is copied.
	RangeSpec    string `json:"-"`
	WildcardSpec string `json:"-"`
}

// UsableValue returns the prefix a policy or NAT resolver may enforce:
// Value, or "" if the entry has no prefix, carries any unsupported/unknown
// value form (#9524/#11508), was authored with two distinct prefixes
// (#14967), or carries trailing tokens past its legitimate arity (#3332,
// #14967). Each taint keeps an ambiguous entry from being enforced as an
// arbitrarily chosen subset; "" is the existing "resolves to no usable
// address" signal (#2229, #3149, #3261). Value itself remains available to
// show surfaces so they can render what the operator configured.
func (a *Address) UsableValue() string {
	if a == nil || len(a.UnimplementedForms) > 0 || len(a.DuplicatePrefixes) > 0 || len(a.TrailingTokens) > 0 || a.OversizedRange != "" {
		return ""
	}
	if len(a.ExpandedPrefixes) > 0 {
		return a.ExpandedPrefixes[0]
	}
	if a.DNSName != "" {
		if len(a.DNSAddresses) > 0 {
			return a.DNSAddresses[0]
		}
		return ""
	}
	return a.Value
}

// UsableValues returns every prefix a resolver may enforce: the single
// prefix, the native range/wildcard expansion, or the current DNS snapshot.
// Tainted entries (unsupported/unknown form, duplicate prefix, trailing
// tokens, invalid range) return nil (#9524/#14967/#15673).
func (a *Address) UsableValues() []string {
	if a == nil || len(a.UnimplementedForms) > 0 || len(a.DuplicatePrefixes) > 0 || len(a.TrailingTokens) > 0 || a.OversizedRange != "" {
		return nil
	}
	if len(a.ExpandedPrefixes) > 0 {
		return append([]string(nil), a.ExpandedPrefixes...)
	}
	if a.DNSName != "" {
		return append([]string(nil), a.DNSAddresses...)
	}
	if a.Value != "" {
		return []string{a.Value}
	}
	return nil
}

// AddressSet is a named group of addresses and/or nested address-sets.
type AddressSet struct {
	Name        string
	Addresses   []string // references to Address names
	AddressSets []string // references to other AddressSet names (nested)
	// UnknownMembers records the raw member keywords inside an address-set
	// body that are NOT a recognized member statement (`address`,
	// `address-set`, or `description`). The member switch in
	// parseAddressBookEntries had no default arm, so a typo'd member keyword
	// (e.g. `addres foo` for `address foo`, or a mistyped `address-set`) was
	// SILENTLY DROPPED — the set was under-populated, and if it was referenced
	// by a DENY policy the deny matched FEWER addresses than the operator
	// intended (a fail-open under-match; traffic meant to be blocked is
	// permitted). Mirroring ApplicationSet.UnknownMembers (#3890), the
	// offending keyword is recorded here and the deferred gate
	// (validateAddressSetMembersDefinedStrict) hard-rejects the first one on
	// the strict commit path / warns on the tolerant load / peer-sync path.
	// On the tolerant path the recorded keyword additionally poisons every
	// resolver (strict mirror, runtime expansion, representability) so the
	// narrowed set fails closed instead of passing with fewer members
	// (#11822).
	UnknownMembers []string
}

// ApplicationsConfig holds application definitions.
type ApplicationsConfig struct {
	Applications    map[string]*Application
	ApplicationSets map[string]*ApplicationSet
	// MixedDirectTermApps records the names of user-defined applications that
	// carried BOTH a direct match body (protocol / destination-port /
	// source-port / inactivity-timeout / timeout / icmp-type / icmp-code / alg)
	// AND one or more `term` sub-blocks. Junos requires a custom application to
	// be EITHER scalar/direct OR term-based, never both. compileApplications
	// stores only the synthesized term applications for a term-bearing app, so
	// the direct body was SILENTLY DROPPED (a fail-open under-match for a deny
	// application). The offending parent names are recorded here and the deferred
	// gate (validateApplicationStructureStrict) hard-rejects them on the strict
	// commit path / warns on the tolerant load / peer-sync path (#3366).
	MixedDirectTermApps []string
	// CollidingNames records names rejected by the strict application namespace
	// gate. Tolerant policy expansion refuses these references rather than
	// resolving whichever map write happened to win.
	CollidingNames map[string]struct{} `json:"-"`
}

// ApplicationSet groups multiple applications or nested application-sets.
type ApplicationSet struct {
	Name         string
	Applications []string // references to Application or ApplicationSet names
	// UnknownMembers records the raw member keywords inside an application-set
	// body that are NOT a recognized member statement (`application` or
	// `application-set`). The schema declares `application-set` as an opaque
	// args:1 leaf (children:nil), so the SchemaValidate walk never reaches its
	// members; before #3890 compileApplications had no default arm on the
	// member switch, so a typo'd member keyword (e.g. `applicaton foo` for
	// `application foo`, or a mistyped `application-set`) was SILENTLY DROPPED —
	// the set was under-populated, and if it was referenced by a DENY policy the
	// deny matched FEWER applications than the operator intended (a fail-open
	// under-match; traffic meant to be blocked is permitted). Mirroring
	// UnknownTermLeaves, the offending keyword is recorded here and the deferred
	// gate (validateApplicationSyntaxStrict) hard-rejects the first one on the
	// strict commit path / warns on the tolerant load / peer-sync path (#3890).
	UnknownMembers []string
	// UnknownMemberValues holds the value tokens of the UnknownMembers
	// statements, in order (#9595). A misspelled `applicaton junos-ssh` records
	// "applicaton" in UnknownMembers and "junos-ssh" here. A value that resolves
	// as an application or application-set marks a lost member reference, which
	// the userspace expansion refuses on the tolerant path.
	UnknownMemberValues []string
	// implicitTermApp marks an implicit ApplicationSet synthesized by
	// compileApplications for a term-bearing `applications application <name>`
	// stanza (#19371), so per-candidate completion authorization prices it
	// under `applications application <name>` rather than `application-set`.
	implicitTermApp bool
}

// Application defines a network application by protocol and port.
type Application struct {
	Name string
	// parentAppName records the parent `applications application <name>` stanza
	// for a term-synthesized entry (`<parent>-<term>`) created by
	// compileApplications (#19371), so per-candidate completion authorization
	// prices the synthesized entry against both its parent and term paths.
	parentAppName     string
	Protocol          string // tcp, udp, icmp, or numeric ("47")
	DestinationPort   string // "80", "8080-8090"
	SourcePort        string // "1024-65535" (optional)
	InactivityTimeout int    // seconds (0 = default; see InactivityTimeoutNever)
	// InactivityTimeoutNever is Junos inactivity-timeout never (#15207):
	// disable the per-application idle timeout. Encoded on the userspace
	// wire as InactivityTimeout == appTimeoutNeverWireSecs (86401).
	InactivityTimeoutNever bool
	ALG                    string // "ssh", "ftp", etc. (informational)
	Description            string
	// ICMPType / ICMPCode constrain an ICMP/ICMPv6 application to a single
	// message type (and optionally code), e.g. junos-icmp-ping = ICMP type 8
	// (echo-request). nil means "no constraint" — the application matches every
	// type/code of its protocol. #11340.
	ICMPType *uint8
	ICMPCode *uint8
	// UnknownTimeouts records the raw `inactivity-timeout` / `timeout` tokens
	// (top-level or inline-term) that did NOT parse to a valid integer in the
	// accepted 1..86400-second range. compileApplications cannot return an
	// error from the per-leaf parse without breaking the tolerant load path, so
	// — mirroring UnknownActions / UnknownFlexMatch — it records the offending
	// raw token here and the deferred gate (validateApplicationSpecsStrict)
	// hard-rejects it on the strict commit path / warns on the lenient
	// load / peer-sync path. A malformed value left InactivityTimeout at its
	// zero default, silently falling the application back to the global
	// per-protocol timeout instead of the configured one (#3320).
	UnknownTimeouts []string
	// UnknownICMP records the raw `icmp-type` / `icmp-code` tokens (top-level or
	// inline-term) that resolved neither as an integer in 0..255 nor (for
	// icmp-type, #15198) as a Junos symbolic name for the application's
	// protocol. The schema validates the TOP-LEVEL leaves at commit-check,
	// but the inline `term` is opaque to the schema walk (children:nil), so
	// a malformed inline `icmp-type` would otherwise be silently dropped —
	// leaving the term UNCONSTRAINED, i.e. matching every ICMP type (a
	// fail-open widening, the inverse of the #3348 fix). Mirroring
	// UnknownTimeouts, the offending raw token is recorded here and the
	// deferred gate (validateApplicationSpecsStrict) hard-rejects it on the
	// strict commit path / warns on the lenient load / peer-sync path
	// (#3348).
	UnknownICMP []string
	// UnknownTermLeaves records the raw tokens inside an inline
	// `application <a> term <t> { ... }` that are NOT a recognized term leaf
	// (protocol / source-port / destination-port / inactivity-timeout / timeout
	// / icmp-type / icmp-code / alg). The inline `term` is declared as an opaque
	// `args:1` schema leaf (children:nil), so the SchemaValidate walk cannot
	// reach inside it; before #3352 parseApplicationTerms had no default arm, so
	// an unknown leaf (a typo like `destination-poort 22`) was silently dropped
	// along with its value — the term kept only its remaining constraints and a
	// narrow permit/deny term widened to all-protocol (e.g. all-TCP). Mirroring
	// UnknownTimeouts / UnknownICMP, the offending token is recorded here and the
	// deferred gate (validateApplicationSpecsStrict) hard-rejects the first one
	// on the strict commit path / warns on the tolerant load / peer-sync path
	// (#3352).
	UnknownTermLeaves []string
	// IncompleteTermLeaves records RECOGNIZED value-taking leaves inside an
	// inline `term` that carried NO value — the keyword was the last token, so
	// there was nothing to consume (#6564 member 9). parseApplicationTerms
	// guards every consuming arm with `if i+1 < len(keys)` and has no else, and
	// the `default:` arm that feeds UnknownTermLeaves is unreachable for a
	// keyword the switch recognizes, so the constraint was dropped in silence
	// and the term WIDENED — `term t1 protocol tcp destination-port` matched
	// every TCP port. Distinct from UnknownTermLeaves because the keyword IS
	// supported; only its value is missing, and the two are worded differently
	// by validateApplicationSpecsStrict. Strict on commit / commit-check, warn
	// on the tolerant load / peer-sync path (lenientApplicationSpecs, #2142).
	IncompleteTermLeaves []string
	// DuplicateTermLeaves records the names of single-valued (scalar) leaves
	// (destination-port / source-port / inactivity-timeout / timeout / alg /
	// icmp-type / icmp-code) that
	// appeared MORE THAN ONCE with a CONFLICTING (different) value inside one
	// inline `application <a> term <t>`. The inline term is opaque to the
	// SchemaValidate walk, so a repeated scalar leaf — via apply-groups, flat-set
	// ordering, or hand authoring — was last-writer-wins: parseApplicationTerms
	// overwrote the earlier value with no validation, silently narrowing (or
	// widening) the term to the final token by parse order. An idempotent repeat
	// (the same value again, e.g. the `timeout` / `inactivity-timeout` aliases
	// both set to the same number) is harmless and is NOT recorded. `protocol` is
	// NOT tracked here — a repeated `protocol` is the documented
	// multi-protocol-term syntax. Mirroring UnknownTermLeaves, the offending leaf
	// name is recorded and the deferred gate (validateApplicationStructureStrict)
	// hard-rejects the first one on the strict commit path / warns on the tolerant
	// load / peer-sync path (#3366; icmp-type / icmp-code added in #6766 — their
	// omission let a conflicting repeat silently narrow a referenced deny to the
	// LAST type/code).
	DuplicateTermLeaves []string
	// DuplicateDirectLeaves records the names of single-valued (scalar) DIRECT
	// match leaves (protocol / destination-port / source-port / inactivity-timeout
	// / timeout / icmp-type / icmp-code / alg) that appeared MORE THAN ONCE with a
	// CONFLICTING (different) value directly on one `applications application
	// <name>` body — the direct-body analogue of DuplicateTermLeaves. The direct
	// scalar loop in compileApplications assigns each leaf straight into a SINGLE
	// typed field, so a repeated conflicting leaf (protocol tcp; protocol udp;
	// destination-port 22; destination-port 53) was last-writer-wins: only the
	// FINAL value was enforced with no commit error, so a deny referencing the
	// application covered FEWER protocol/port combinations than authored and could
	// fall through to a permit / default-permit (a fail-open under-match). This is
	// reachable whenever the AST carries duplicate sibling leaves — a hierarchical
	// config load / paste, an apply-groups merge, or a peer-synced serialized
	// config; flat-set `SetPath` collapses a single-value leaf to the last value
	// before the compiler runs, so it cannot reproduce the drop. An idempotent
	// same-value repeat is NOT recorded. Unlike DuplicateTermLeaves, `protocol` IS
	// tracked here — the direct body has no multi-protocol syntax (Application.Protocol
	// is a single field), so a second protocol silently overwrites rather than
	// adding a term. Mirroring DuplicateTermLeaves, the offending leaf name is
	// recorded and the deferred gate (validateApplicationStructureStrict)
	// hard-rejects the first one on the strict commit path / warns on the tolerant
	// load / peer-sync path (#5574).
	DuplicateDirectLeaves []string
	// IncompleteDirectLeaves records recognized value-taking leaves on the
	// DIRECT application body that were left with no value — the direct-body
	// twin of IncompleteTermLeaves (#8339). It also carries the literal
	// "term" for a nameless term — an empty container `term { }` or a bare
	// `term` with no name — which yields no named term at all (#14340);
	// the strict gate words that entry as a missing term name.
	//
	// Worded separately from UnknownDirectLeaves because the keyword IS
	// supported: calling it an unknown statement sends the operator looking for
	// a typo that is not there. The consequence is worse than a dropped
	// statement — nodeVal returns "" for a 1-key childless node and
	// portInSpec("") matches EVERY port, so a dangling `destination-port`
	// WIDENS the application instead of narrowing it, and does so on the strict
	// commit path where the config renders exactly as typed.
	IncompleteDirectLeaves []string
	// UnknownDirectLeaves records the raw tokens directly under an
	// `applications application <name>` body that are NOT a recognized direct
	// match leaf (protocol / destination-port / source-port /
	// inactivity-timeout / timeout / icmp-type / icmp-code / alg / description /
	// term) — the DIRECT-body analogue of UnknownTermLeaves.
	//
	// #6524: the flat-set grammar builds `set a b c d` as a CHAIN of single-key
	// nodes, so `set applications application myapp protocol tcp
	// destination-port 8080` nests `destination-port` UNDER the value node
	// `tcp` rather than beside `protocol`. applicationDirectLeaves now follows
	// that chain, so a token it cannot map to a known leaf keyword is real
	// operator garbage rather than a shape the walk failed to reach. Two forms
	// land here:
	//
	//   - a bracketed list on a single-valued leaf — `protocol [ tcp udp ]`,
	//     `destination-port [ 22 23 ]`. Junos gives a direct application body
	//     ONE protocol and ONE port (multi-valued matching is what `term`
	//     sub-blocks are for), and Application.Protocol / .DestinationPort are
	//     single fields that cannot represent the set, so every value past the
	//     first was silently dropped;
	//   - a typo'd leaf keyword (`destination-poort 8080`), silently dropped
	//     along with its value.
	//
	// Either way the dropped token changes what the application matches, in
	// whichever DIRECTION the dropped constraint pointed: losing a port or
	// icmp-type WIDENS it (pkg/policymatch treats an empty DestinationPort as
	// match-any, so a permit over-permits), while losing an alternative from a
	// bracketed protocol list NARROWS it to the first value (so a deny
	// under-matches). Both are wrong; neither is uniformly "widening".
	//
	// `description` never contributes to this list from its own token run. It is
	// a TAIL leaf (Junos takes its text to the end of the statement), so
	// applicationDirectLeaves joins the run into the description text rather
	// than recording the second and later words here. That covers
	// `description destination-port` (text that happens to spell a keyword —
	// the leaf's value slot is reserved before the keyword scan resumes) and a
	// multi-word description PACKED onto one node's Keys. Rejecting a METADATA
	// leaf that cannot affect what the application matches would be pure
	// friction, and that spelling committed on master.
	//
	// The join is deliberately NOT a claim that every multi-word description
	// now commits. A description that HEADS a flat-set chain
	// (`set ... description my web app ...`) parks its tail in a CHILD node, so
	// "web" opens a fresh run and IS recorded here — and SchemaValidate rejects
	// the same line independently ("unexpected trailing token"). Master
	// rejected it by that same schema gate, so this is parity, not a new
	// refusal; see TestDescriptionIsATailLeaf, which pins both positions.
	//
	// The `scalar: true` arity the schema enforces for `description`
	// (validateScalarValueLeaf / #3332) is untouched. It governs the SIBLING
	// spelling and the head-of-chain spelling; the only position it does not
	// reach is a description packed into a chain TAIL, below the depth the
	// schema walk descends to — which is exactly the position the join above
	// exists to cover. So no config that was committable on master is newly
	// refused.
	//
	// Mirroring UnknownTermLeaves, the offending token is recorded here and the
	// deferred gate (validateApplicationSyntaxStrict) hard-rejects the first one
	// on the strict commit path / warns on the tolerant load / peer-sync path
	// (#1960 no-brick).
	UnknownDirectLeaves []string
	// UnknownDirectTokens holds EVERY token of each unrecognized direct-body run,
	// keyword first, plus anything a flat-set chain parked below it (#9595). The
	// keyword alone (UnknownDirectLeaves) cannot tell a lost match constraint
	// (`destination-poort 22`) from a harmless stray (`bogus value`); the value
	// shape, together with the compiled match, can. Strict-commit error text still
	// reads UnknownDirectLeaves only.
	UnknownDirectTokens []string
}

// PKIConfig captures `security pki` (#15752, G18-01). Accepted-only:
// see SecurityConfig.PKI.
type PKIConfig struct {
	CAProfiles map[string]*PKICAProfile
}

// MarshalJSON redacts credentials embedded in the enrollment and CRL
// URLs on every JSON render (#16732). A SCEP enrollment or CRL URL can
// carry userinfo or a query credential, and the REST config-read
// surface json-encodes the compiled *Config directly, so the plain
// string fields marshalled VERBATIM — while the raw-AST `show
// configuration` surface already transforms the same leaves through
// RedactURL (its generic `url` leaf). This makes the two agree
// (#6703/#6733). RedactURL leaves a credential-free URL untouched, so
// an ordinary config renders identically.
//
// The receiver is a VALUE for robustness rather than necessity:
// PKIConfig holds `CAProfiles map[string]*PKICAProfile`, so a pointer
// receiver would be reached today. A value receiver is reached
// through BOTH a *PKICAProfile and a PKICAProfile, so it keeps
// working if the container is ever changed to hold values — a
// redaction that silently stops applying when a field's container
// changes shape is the failure the #6733 census exists to catch.
//
// The alias type sheds this method to avoid recursion while
// preserving every field, so a field added to PKICAProfile later is
// still marshalled.
func (p PKICAProfile) MarshalJSON() ([]byte, error) {
	type alias PKICAProfile
	v := alias(p)
	v.EnrollmentURL = RedactURL(v.EnrollmentURL)
	v.CRLURL = RedactURL(v.CRLURL)
	return json.Marshal(v)
}

// PKICAProfile is one `security pki ca-profile <name>` stanza.
type PKICAProfile struct {
	Name                    string
	CAIDentity              string // ca-identity <id>
	EnrollmentURL           string // enrollment url <url>
	EnrollmentRetry         string // enrollment retry <n> (captured verbatim)
	EnrollmentRetryInterval string // enrollment retry-interval <seconds>
	RevocationCheck         string // "crl", "use-ocsp", "disable", or ""
	CRLURL                  string // revocation-check crl url <url>
}

// IPsecConfig holds IPsec VPN configuration.
type IPsecConfig struct {
	// Phase 1 (IKE)
	IKEProposals map[string]*IKEProposal
	IKEPolicies  map[string]*IKEPolicy
	Gateways     map[string]*IPsecGateway

	// Phase 2 (IPsec)
	Proposals map[string]*IPsecProposal
	Policies  map[string]*IPsecPolicyDef
	VPNs      map[string]*IPsecVPN
}

// IKEProposal defines Phase 1 (IKE) negotiation parameters.
type IKEProposal struct {
	Name          string
	AuthMethod    string // "pre-shared-keys"
	EncryptionAlg string // "aes-256-cbc"
	AuthAlg       string // "sha-256"
	DHGroup       int    // DH group number (0 = not configured; bad values are never stored, see DHGroupInvalidSpec)
	// DHGroupInvalidSpec (#9919 F-161) records the RAW `dh-group` token when
	// it was present but not a usable spellable group: an unparseable value
	// ("nonsense"), a present-but-empty leaf ("(empty)"), or a numeric group
	// the renderer cannot spell (99, 17/18, 0, negatives). The parse drops
	// such a value to DHGroup 0 (indistinguishable from "not configured"),
	// which silently drops the modp term from the negotiated proposal. The
	// strict commit gate rejects these in SchemaValidate before the compiler
	// runs; the tolerant path (compileTreeLenient, used by Store.Load and HA
	// SyncApply) does not. This field is the compile-time artifact
	// validateIPsecDHGroupsStrict reads so the tolerant path can WARN
	// instead of accepting in silence, and the renderer reads so it can SKIP
	// the VPN instead of negotiating weakened crypto. Mirror of
	// LifetimeSecondsInvalidSpec (#9008). Not serialised: it is a diagnostic
	// about the input text, not configuration state.
	DHGroupInvalidSpec string `json:"-"`
	LifetimeSeconds    int
	// LifetimeSecondsInvalidSpec (#9008) records the RAW `lifetime-seconds`
	// token when it was present but not a usable positive integer. The
	// parse above drops such a value on the floor: a non-integer leaves
	// LifetimeSeconds at 0 (indistinguishable from "not configured") and a
	// negative parses cleanly and is STORED, so neither case is recoverable
	// from the compiled int alone. The strict commit gate rejects these in
	// SchemaValidate before the compiler runs; the tolerant path
	// (compileTreeLenient, used by Store.Load and HA SyncApply) does not,
	// which is the #9008 defect. This field is the compile-time artifact
	// validateIPsecProposalLifetimesStrict reads so the tolerant path can
	// WARN instead of accepting in silence. Not serialised: it is a
	// diagnostic about the input text, not configuration state.
	LifetimeSecondsInvalidSpec string `json:"-"`
}

// IKEPolicy defines Phase 1 policy (mode, proposal reference, PSK).
type IKEPolicy struct {
	Name string
	Mode string // "main" or "aggressive"
	// ProposalSet is a Junos predefined IKE proposal-set keyword
	// (standard, basic, compatible, suiteb-gcm-128, suiteb-gcm-256).
	// When set and no explicit Proposals are given, the compiler expands
	// it into concrete synthetic IKE proposals (expandIKEProposalSets,
	// #4297) so the common vSRX shorthand commits a working tunnel instead
	// of being silently dropped.
	ProposalSet string
	// Proposals is the ordered list of IKE proposal references. Junos
	// `proposals [ p1 p2 ]` offers every listed proposal for phase-1
	// negotiation; reading only the first (the pre-#3904 scalar) narrowed
	// crypto negotiation so a peer requiring the second proposal could not
	// establish. Rendered comma-joined into the swanctl `proposals =` line.
	Proposals []string
	// LocalCertificate (#15752, G18-02) is the Junos
	// `security ike policy <pol> local-certificate <cert>` leaf: the
	// certificate counterpart to pre-shared-key. The effective cert for a
	// VPN is the gateway's LocalCertificate when set, else this policy
	// value (EffectiveLocalCertificate) — mirroring ipsecVPNEffPSK.
	LocalCertificate string
	PSK              Secret // pre-shared key; redacted on JSON/YAML marshal (#2053)
	pskFile          string // optional 0600 secretfile path resolved during compile (#19589)
	// PSKHex (#15027, A16-04) records that PSK was authored as
	// `pre-shared-key hexadecimal <hex>`: PSK holds the hex digits and
	// the swanctl renderer must emit them as raw bytes (`secret =
	// 0x<hex>`), not as an ASCII string. False for `ascii-text` (and
	// for the legacy unqualified VPN-level form), preserving today's
	// quoted-ASCII render.
	PSKHex bool
	// PSKQualifierInvalidSpec (#15027) records the RAW qualifier token
	// when a `pre-shared-key` leaf carried anything other than
	// `ascii-text` / `hexadecimal` (or a hexadecimal value that is not
	// even-length hex), so validateIPsecPSKQualifierStrict can reject
	// it at strict commit and warn on the tolerant path. Mirrors the
	// DHGroupInvalidSpec pattern (#9919). Not serialised: it is a
	// diagnostic about the input text, not configuration state.
	PSKQualifierInvalidSpec string `json:"-"`
}

// IPsecProposal defines Phase 2 (ESP) encryption and authentication parameters.
type IPsecProposal struct {
	Name          string
	Protocol      string // "esp"
	EncryptionAlg string // "aes-256-cbc", "aes-128-gcm"
	AuthAlg       string // "hmac-sha-256" (ignored for GCM)
	DHGroup       int    // DH group number (0 = not configured; bad values are never stored, see DHGroupInvalidSpec)
	// DHGroupInvalidSpec (#9919 F-161) records the RAW `dh-group` token when
	// it was present but not a usable spellable group — mirror of the IKE
	// proposal field above, read by the same validator and renderer.
	DHGroupInvalidSpec string `json:"-"`
	LifetimeSeconds    int
	// LifetimeSecondsInvalidSpec (#9008) records the RAW `lifetime-seconds`
	// token when it was present but not a usable positive integer. The
	// parse above drops such a value on the floor: a non-integer leaves
	// LifetimeSeconds at 0 (indistinguishable from "not configured") and a
	// negative parses cleanly and is STORED, so neither case is recoverable
	// from the compiled int alone. The strict commit gate rejects these in
	// SchemaValidate before the compiler runs; the tolerant path
	// (compileTreeLenient, used by Store.Load and HA SyncApply) does not,
	// which is the #9008 defect. This field is the compile-time artifact
	// validateIPsecProposalLifetimesStrict reads so the tolerant path can
	// WARN instead of accepting in silence. Not serialised: it is a
	// diagnostic about the input text, not configuration state.
	LifetimeSecondsInvalidSpec string `json:"-"`
	// LifetimeKilobytes is the Junos ESP volume-based rekey threshold
	// (`lifetime-kilobytes`). It is CAPTURED so the #4313 closed-world flip
	// on `security ipsec proposal` is leaf-complete (a valid proposal
	// carrying it is not false-rejected) and so ValidateConfig can emit the
	// accepted-only advisory — the userspace dataplane / strongSwan renderer
	// does not yet program a volume-based rekey, so the value is accepted but
	// not enforced (config-only parity, #2078/#4231 doctrine).
	LifetimeKilobytes int
}

// IPsecPolicyDef defines Phase 2 policy (PFS + proposal reference).
type IPsecPolicyDef struct {
	Name     string
	PFSGroup int // PFS DH group number (0 = disabled; bad values are never stored, see PFSGroupInvalidSpec)
	// PFSGroupInvalidSpec (#9919 F-161) records the RAW `perfect-forward-
	// secrecy keys` token when it was present but not a usable spellable
	// group — mirror of DHGroupInvalidSpec for the policy-level PFS stanza.
	PFSGroupInvalidSpec string `json:"-"`
	// ProposalSet is a Junos predefined IPsec proposal-set keyword
	// (standard, basic, compatible, suiteb-gcm-128, suiteb-gcm-256).
	// When set and no explicit Proposals are given, the compiler expands
	// it into concrete synthetic ESP proposals (expandIPsecProposalSets,
	// #4297). Mirror of IKEPolicy.ProposalSet.
	ProposalSet string
	// Proposals is the ordered list of IPsec (ESP) proposal references.
	// Junos `proposals [ p1 p2 ]` offers every listed proposal; the
	// pre-#3904 scalar truncated to the first, narrowing negotiation.
	// Rendered comma-joined into the swanctl `esp_proposals =` line. Since
	// swanctl emits one child `rekey_time`, all renderable proposals in the
	// list must agree on LifetimeSeconds.
	Proposals []string
}

// IPsecGateway defines a remote IKE gateway.
type IPsecGateway struct {
	Name string
	// Addresses holds the peer remote gateway endpoint(s) in authored order,
	// deduplicated (#17252). Validators, family-hint helpers, and the swanctl
	// renderer consume this slice directly; the renderer joins it with ","
	// only at the `remote_addrs =` output seam.
	Addresses []string
	// Address is the deprecated comma-joined projection of Addresses
	// (strings.Join(Addresses, ",")), populated for one release so JSON/REST
	// payloads, show output, and legacy direct-constructed callers remain
	// backward-compatible (#15766, #17252). New code must read Addresses (or
	// EffectiveAddresses).
	Address          string
	DynamicHostname  string // dynamic peer IKE identity hostname (expected FQDN identity, NOT a DNS dial address; #14590)
	ResponderOnly    bool   // dynamic peer (bare `dynamic` or `dynamic hostname`): responder-only (remote_addrs = %any, never initiated)
	LocalAddress     string // local IP
	IKEPolicy        string // IKE policy reference
	ExternalIface    string // external-facing interface
	LocalCertificate string // local certificate name for pubkey auth (gateway wins over ike-policy, #15752)
	Version          string // "v1-only", "v2-only" (empty = both)
	NoNATTraversal   bool   // disable NAT-T (legacy, use NATTraversal)
	NATTraversal     string // "enable" (default), "disable", "force"
	// DPDEnable records that a `dead-peer-detection` stanza is present, so a
	// bare `dead-peer-detection;` (Junos: enable DPD with defaults) or an
	// interval-only / threshold-only form enables DPD even though no explicit
	// mode keyword was given. It is the single source of truth for "is DPD
	// on"; DeadPeerDetect only carries the explicit mode keyword (#3994).
	DPDEnable      bool
	DeadPeerDetect string // explicit mode: "always-send", "optimized", "probe-idle-tunnel" (empty = Junos default / bare stanza)
	DPDInterval    int    // seconds
	DPDThreshold   int    // retry count before peer is considered dead
	LocalIDType    string // "hostname", "inet", "fqdn", "key-id", "distinguished-name", ...
	LocalIDValue   string // identity value (empty for bare distinguished-name, #15752)
	// LocalDNModifier / RemoteDNModifier (#15752, G18-03) record the Junos
	// distinguished-name qualifier: "" (bare/direct DN), "container" or
	// "wildcard". The DN itself rides in LocalIDValue/RemoteIDValue.
	LocalDNModifier  string
	RemoteIDType     string // "hostname", "inet", "fqdn", "key-id", "distinguished-name", ...
	RemoteIDValue    string // identity value (empty for bare distinguished-name, #15752)
	RemoteDNModifier string
	// DynamicHostnameExtras holds tokens that rode past the FQDN on a
	// compact-hierarchical `dynamic hostname <fqdn> <extra>` line (#3332).
	// The flat-set form lands `hostname <fqdn>` as a scalar child the generic
	// arity gate covers, but the compact-hierarchical form collapses
	// `hostname <fqdn> <extra>` onto the parent `dynamic` node's Keys and the
	// compiler reads only Keys[2], silently dropping the rest.
	// validateTrailingTokensStrict rejects these at commit (lenient downgrade
	// on the tolerant load / peer-sync path).
	DynamicHostnameExtras []string
}

type IPsecTrafficSelector struct {
	Name     string
	LocalIP  string
	RemoteIP string
}

// MarshalJSON redacts any credential embedded in InlineEndpoints on JSON
// render (#6733/#17252). RedactURL leaves ordinary IPs and hostnames
// untouched while failing closed if a credential-bearing URL ever reaches
// InlineEndpoints on a tolerant load. Value receiver matches PKICAProfile so
// both IPsecVPN and *IPsecVPN are covered; the alias preserves every field.
func (v IPsecVPN) MarshalJSON() ([]byte, error) {
	type alias IPsecVPN
	out := alias(v)
	out.InlineEndpoints = redactURLSlice(out.InlineEndpoints)
	return json.Marshal(out)
}

// IPsecVPN defines an IPsec VPN tunnel.
type IPsecVPN struct {
	Name string
	// GatewayRef names the referenced IKE gateway object in
	// IPsecConfig.Gateways, resolved once during compilation (#17252).
	// Empty when the VPN has no gateway, uses legacy inline peer endpoints
	// (InlineEndpoints), or carries an unresolved/dangling gateway name.
	GatewayRef string
	// InlineEndpoints holds the peer endpoint(s) for a legacy inline-endpoint
	// VPN (whose configured `gateway` leaf does not name a defined gateway
	// object in IPsecConfig.Gateways and parses as a usable endpoint list),
	// in authored order and deduplicated, resolved once during compilation
	// (#17252).
	InlineEndpoints []string
	// Gateway is the deprecated raw `gateway` leaf value (either a named
	// gateway reference, a legacy inline endpoint list, or an unresolved
	// dangling name), retained for one release for backward-compatible JSON,
	// show output, diagnostics, and direct-constructed test fixtures (#17252).
	// New code must inspect GatewayRef / InlineEndpoints (or ResolveVPNGateway).
	Gateway     string
	IPsecPolicy string // IPsec policy reference
	LocalID     string // local traffic selector (CIDR)
	RemoteID    string // remote traffic selector (CIDR)
	PSK         Secret // pre-shared key (legacy, prefer IKE policy); redacted on marshal (#2053)
	pskFile     string // optional 0600 secretfile path resolved during compile (#19589)
	// PSKHex / PSKQualifierInvalidSpec (#15027): mirror of the IKEPolicy
	// fields — a VPN-level `pre-shared-key hexadecimal <hex>` renders
	// as `secret = 0x<hex>`; an unknown qualifier or malformed hex is
	// recorded for validateIPsecPSKQualifierStrict.
	PSKHex                  bool
	PSKQualifierInvalidSpec string `json:"-"`
	LocalAddr               string // local address
	BindInterface           string // tunnel interface (e.g. "st0.0") — creates xfrmi with if_id
	DFBit                   string // "copy", "set", "clear"
	EstablishTunnels        string // "immediately", "on-traffic", "responder-only"; "" = Junos default on-traffic (#14592)
	TrafficSelectors        map[string]*IPsecTrafficSelector
	// Manual records a `manual { ... }` manual-key SA block (#4300, V-4).
	// xpf does not support manual-key SAs; the block used to be silently
	// dropped, leaving a dead tunnel that committed OK. It is now captured
	// so validateIPsecManualKeyStrict can hard-reject it at commit with a
	// clear "use an IKE-negotiated VPN" message (lenient warn on load).
	Manual bool
	// VPNMonitor records a `vpn-monitor { ... }` block (#4299, V-3). xpf
	// does not implement vpn-monitor's ICMP-probe liveness / st0
	// interface-state coupling; the stanza is accepted and captured so
	// ValidateConfig can emit an accepted-but-not-enforced advisory
	// (mirroring the #2078/#4231 doctrine) rather than silently dropping it.
	VPNMonitor                bool
	VPNMonitorSourceInterface string
	VPNMonitorDestinationIP   string
	VPNMonitorOptimized       bool
}
