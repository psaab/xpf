// Package flowexport implements NetFlow v9 and IPFIX (NetFlow v10) flow
// data export. Session-close events are turned into flow records and
// shipped to remote collectors over UDP, with per-zone direction
// filtering and 1-in-N session sampling.
//
// The package is split by responsibility:
//   - manager.go   — resolved export config, sampling scheduler, the
//     shared FlowRecord shape, and the BuildExportConfig family of
//     config resolvers.
//   - netflow.go   — NetFlow v9 template/record encoding and the
//     Exporter that drives it.
//   - ipfix.go     — IPFIX (v10) template/record encoding and the
//     IPFIXExporter that drives it.
//   - transport.go — collector connection management and per-family
//     batch accumulation shared by both exporters.
package flowexport

import (
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
)

// SamplingDir tracks per-zone sampling direction flags for one address
// family (#14608: `family inet` and `family inet6` sampling are separate
// selections — an inet-only flag must not select an IPv6 flow).
type SamplingDir struct {
	Input  bool
	Output bool
}

// FamilySamplingDirs carries the per-zone sampling directions for both
// address families (#14608). The zero value is the unrestricted state
// (both maps nil: no zone restriction for either family). For each
// family independently: a nil map means unrestricted for that family,
// and a non-nil empty map fails closed (deny) for that family.
//
// #15230 (A46-05): IfacesV4/IfacesV6 additionally carry the per-interface
// selection keyed by authored unit ref ("ge-0/0/0.0"). Zone maps alone
// OR every interface of a zone together, so an unsampled interface's
// flows were exported whenever a zone-mate was sampled. When an iface
// map is non-nil for a family, SampledForOpen requires the record's
// own ingress/egress interface to be selected; the zone maps remain for
// hand-built configs and FlowDirectionIface's zone fallback. A nil iface map
// means "no per-interface data" and preserves pure zone semantics.
type FamilySamplingDirs struct {
	V4       map[uint16]SamplingDir
	V6       map[uint16]SamplingDir
	IfacesV4 map[string]SamplingDir
	IfacesV6 map[string]SamplingDir
}

// dirsFor returns the per-zone directions for one family.
func (z FamilySamplingDirs) dirsFor(isIPv6 bool) map[uint16]SamplingDir {
	if isIPv6 {
		return z.V6
	}
	return z.V4
}

// ifacesFor returns the per-interface directions for one family (#15230).
func (z FamilySamplingDirs) ifacesFor(isIPv6 bool) map[string]SamplingDir {
	if isIPv6 {
		return z.IfacesV6
	}
	return z.IfacesV4
}

// sampledInterface returns the per-interface direction for an authored
// unit ref ("ge-0/0/0.0") in one family (#15230). ok is false when no
// per-interface data exists for the family or the ref is not selected.
func (z FamilySamplingDirs) sampledInterface(ref string, isIPv6 bool) (SamplingDir, bool) {
	m := z.ifacesFor(isIPv6)
	if m == nil || ref == "" {
		return SamplingDir{}, false
	}
	d, ok := m[canonicalIfaceRef(ref)]
	return d, ok
}

// canonicalIfaceRef normalises an authored interface ref to the
// "name.unit" spelling BuildSamplingZones keys on. Bare refs gain ".0";
// refs already carrying a unit pass through (malformed suffixes pass
// through too and simply miss the map, failing closed).
func canonicalIfaceRef(ref string) string {
	if ref == "" {
		return ""
	}
	// #15946 arm 3: Linux-dash spelling (ge-0-0-0.0, as resolved from an
	// ifindex) must alias the Junos slash spelling the zone authored.
	ref = strings.ReplaceAll(ref, "-", "/")
	if !strings.Contains(ref, ".") {
		return ref + ".0"
	}
	return ref
}

// unrestricted reports whether neither family carries a restriction.
func (z FamilySamplingDirs) unrestricted() bool {
	return z.V4 == nil && z.V6 == nil && z.IfacesV4 == nil && z.IfacesV6 == nil
}

// ExportConfig holds the resolved NetFlow export configuration for a
// single template group: the collectors that referenced one template (or
// the default-template collectors that referenced none), the timeouts and
// v9 field options resolved from THAT template, plus the per-instance
// sampling state.
//
// #2461: before this change a single ExportConfig was built per family
// from the FIRST Go-map-iteration template and broadcast to every
// collector, so a per-flow-server template reference was silently ignored
// and the chosen template flipped across restarts. The resolver now emits
// one ExportConfig per referenced template — the group key is
// (instance, version, template_name); source-address is a deterministic
// sort tiebreak, NOT part of the key, so collectors that share a template
// but pin different source-addresses land in ONE group and each still gets
// its own source-pinned UDP connection from dialCollectors (see
// ResolveV9TemplateGroups / ResolveIPFIXTemplateGroups).
//
// #2462: sampling-instance identity is now first-class. Each sampling
// instance resolves to its OWN ExportConfig(s) carrying its OWN InputRate
// and its OWN sampleCounter, so a flow eligible for instance A exports ONLY
// to instance A's collectors at instance A's rate (1-in-N is independent
// per instance) and NEVER crosses to instance B. The template groups of one
// instance share that instance's sampleCounter (pointer below) so 1-in-N
// stays a single cadence across the instance's templates, but two instances
// never share a counter. Attribution to an instance is by address family:
// ServesInet / ServesInet6 record which families the instance configured a
// collector for, and ServesFamily gates a record so an IPv6 flow is
// not exported by an instance that configured only inet collectors. Two
// instances claiming the SAME (version, family) are genuinely ambiguous (no
// per-interface instance selector exists to attribute a flow) and are
// rejected at commit — see validateSamplingInstanceConflictsStrict.
type ExportConfig struct {
	Collectors          []CollectorConfig
	InstanceName        string // sampling instance this config belongs to (#2462)
	TemplateName        string // referenced template ("" = default group)
	FlowActiveTimeout   time.Duration
	FlowInactiveTimeout time.Duration
	TemplateRefreshRate time.Duration
	SamplingZones       FamilySamplingDirs // per-family; both maps nil=unrestricted, non-nil empty family map=deny that family
	SamplingRate        int                // 1-in-N sampling (0 = export all)
	// ServesInet / ServesInet6 record which address families this instance
	// has a SURVIVING collector group for (#2462, narrowed by #9172): a family
	// whose only group names an undefined template is not served, because
	// nothing would export its records. ServesFamily uses them to
	// attribute a flow to the right instance: an instance with only inet
	// collectors must not export an IPv6 flow. An instance that configured
	// neither (no flow-servers for this version) produces no ExportConfig at
	// all, so both true-everywhere defaults are never observed.
	ServesInet  bool
	ServesInet6 bool
	// GroupIsV6 is the address family of THIS group's collectors (#6811).
	//
	// It is deliberately NOT the same thing as ServesInet/ServesInet6, which
	// stay per-INSTANCE and keep their #2462 meaning ("does this instance serve
	// this family at all"). The instance-level flags gate the single sampling
	// DECISION — a record of a family the instance does not serve must not
	// consume a 1-in-N slot — while GroupIsV6 gates which groups that decision
	// then fans out to. Collapsing the two would either re-open the cross-fan or
	// change the sampling denominator.
	GroupIsV6      bool
	V9TemplateOpts V9TemplateOptions // optional v9 template field control
	// IncludeFlowDir is the resolved `export-extension flow-dir` knob for THIS
	// template group (#3270). When set, the NetFlow v9 / IPFIX template
	// advertises flowDirection (IE 61) and the encoder writes the per-flow
	// direction derived from the per-zone sampling-direction (see
	// FlowDirectionIface). It is opt-in: a group whose template did not request
	// flow-dir leaves IE 61 absent so a collector never ingests a synthetic
	// zero (the #2613 regression). For NetFlow v9 this mirrors
	// V9TemplateOpts.IncludeFlowDir (the v9 template builder reads the latter);
	// the IPFIX exporter, which has no V9TemplateOptions, reads this field.
	IncludeFlowDir bool
	// IfNameProvider supplies (ifIndex -> interfaceName) mappings for periodic
	// IPFIX Interface-Name Options Template + Data Record export (IE 10 + IE 82,
	// #19588). Nil disables interface-name options emission.
	IfNameProvider func() []InterfaceNameMapping `json:"-"`
	// MetadataEnricher optionally populates per-flow IPFIX metadata fields
	// (NextHopIP, SrcAS, DstAS, IngressVRFID, ApplicationID, ApplicationName)
	// at export time (#19588). Nil leaves fields as provided by the event.
	MetadataEnricher func(*FlowRecord) `json:"-"`
	// sampleCounter is the monotonic 1-in-N counter. It is shared by all
	// template groups of one instance. Two instances get separate counters.
	sampleCounter *atomic.Uint64
	counterOnce   sync.Once
	samplingStats *SamplingStats
	statsOnce     sync.Once
}

// SamplingStats is the per-instance outcome snapshot for flow sampling.
// Template groups of an instance share one instance of this type.
type SamplingStats struct {
	evaluated    atomic.Uint64
	selected     atomic.Uint64
	zoneFiltered atomic.Uint64
}

// SamplingStats returns cumulative eligible evaluations, exported selections,
// and zone-filtered sessions for this instance.
func (ec *ExportConfig) SamplingStats() (evaluated, selected, zoneFiltered uint64) {
	stats := ec.stats()
	return stats.evaluated.Load(), stats.selected.Load(), stats.zoneFiltered.Load()
}

// CloneWithSamplingPolicy returns a copy of ec carrying fresh sync.Once guards
// while adopting SamplingRate, SamplingZones, and the shared per-instance
// sampleCounter and samplingStats from policy (#19707). Collector bindings and
// template metadata on ec remain untouched.
func (ec *ExportConfig) CloneWithSamplingPolicy(policy *ExportConfig) *ExportConfig {
	if ec == nil {
		return nil
	}
	cp := &ExportConfig{
		Collectors:          ec.Collectors,
		InstanceName:        ec.InstanceName,
		TemplateName:        ec.TemplateName,
		FlowActiveTimeout:   ec.FlowActiveTimeout,
		FlowInactiveTimeout: ec.FlowInactiveTimeout,
		TemplateRefreshRate: ec.TemplateRefreshRate,
		SamplingZones:       ec.SamplingZones,
		SamplingRate:        ec.SamplingRate,
		ServesInet:          ec.ServesInet,
		ServesInet6:         ec.ServesInet6,
		GroupIsV6:           ec.GroupIsV6,
		V9TemplateOpts:      ec.V9TemplateOpts,
		IncludeFlowDir:      ec.IncludeFlowDir,
		IfNameProvider:      ec.IfNameProvider,
		MetadataEnricher:    ec.MetadataEnricher,
		sampleCounter:       ec.counter(),
		samplingStats:       ec.stats(),
	}
	if policy != nil {
		cp.SamplingRate = policy.SamplingRate
		cp.SamplingZones = policy.SamplingZones
		cp.sampleCounter = policy.counter()
		cp.samplingStats = policy.stats()
	}
	return cp
}

func (ec *ExportConfig) stats() *SamplingStats {
	ec.statsOnce.Do(func() {
		if ec.samplingStats == nil {
			ec.samplingStats = &SamplingStats{}
		}
	})
	return ec.samplingStats
}

// CollectorConfig defines a single NetFlow collector destination.
type CollectorConfig struct {
	Address       string // "host:port"
	SourceAddress string // local bind address (empty = auto)
	// Template is the per-flow-server template the collector referenced
	// ("" = none → default group). It is HALF the grouping key for #2461 and is
	// NOT serialized into the dialed connection; it only steers which
	// ExportConfig (template context) the collector is placed under.
	Template string `json:"-"`
	// IsV6 records the address family the flow-server was configured under
	// (#6811). Before it, family was collapsed to two per-INSTANCE booleans the
	// moment the two families were merged into one collector slice, so an
	// instance carrying `family inet { flow-server A }` AND
	// `family inet6 { flow-server B }` had both booleans true and exported IPv4
	// flows to B and IPv6 flows to A. Carrying family per collector is what lets
	// the grouping partition it back out at BUILD time, so the hot path stays a
	// gate on a precomputed group rather than a per-record collector search.
	IsV6 bool `json:"-"`
}

// ResolveFlowServerVersion returns the export protocol a single
// flow-server is bound to, given the per-server selector and which
// global flow-monitoring version stanzas are configured. Junos binds
// each flow-server to exactly one export version + template; xpf
// honours that binding so a collector never receives both a NetFlow v9
// and an IPFIX datagram for the same flow (#2136).
//
// Resolution:
//   - An explicit per-server selector (`version9` / `version-ipfix`
//     nested under the flow-server) wins outright — but only if the
//     matching global `services flow-monitoring` stanza is configured
//     (the global stanza supplies the template timeouts/fields). A
//     server bound to a version whose global stanza is absent exports
//     nothing (it has no template), matching the existing global gates.
//   - With no per-server selector, the server inherits the single
//     configured global version. When BOTH global versions are set the
//     unbound server resolves to IPFIX (documented precedence): IPFIX
//     (v10) is the IETF-standard superset of NetFlow v9, so an operator
//     who turned on both and did not pin the collector gets the modern
//     protocol — and, critically, exactly ONE datagram stream rather
//     than the pre-#2136 double-export.
//
// Returns "" when the server resolves to no configured version (it is
// then skipped by both collector builders).
func ResolveFlowServerVersion(fs *config.FlowServer, hasV9, hasIPFIX bool) string {
	switch fs.Version {
	case config.FlowServerVersion9:
		if hasV9 {
			return config.FlowServerVersion9
		}
		return ""
	case config.FlowServerVersionIPFIX:
		if hasIPFIX {
			return config.FlowServerVersionIPFIX
		}
		return ""
	}
	// Unbound: inherit the single configured global version. IPFIX wins
	// when both are configured (documented precedence — see above).
	switch {
	case hasIPFIX:
		return config.FlowServerVersionIPFIX
	case hasV9:
		return config.FlowServerVersion9
	default:
		return ""
	}
}

// CountExcludedFlowServers reports excluded flow-server stanzas in the active
// sampling configuration for one resolved export protocol. It is independent
// of surviving exporter groups, so an instance whose every server is excluded
// remains observable.
func CountExcludedFlowServers(svc *config.ServicesConfig, fo *config.ForwardingOptionsConfig, version string) int {
	if fo == nil || fo.Sampling == nil {
		return 0
	}
	hasV9, hasIPFIX := false, false
	if svc != nil && svc.FlowMonitoring != nil {
		hasV9 = svc.FlowMonitoring.Version9 != nil
		hasIPFIX = svc.FlowMonitoring.VersionIPFIX != nil
	}
	count := 0
	for _, inst := range fo.Sampling.Instances {
		if inst == nil {
			continue
		}
		for _, fam := range []*config.SamplingFamily{inst.FamilyInet, inst.FamilyInet6} {
			if fam == nil {
				continue
			}
			for _, fs := range fam.FlowServers {
				if fs != nil && ResolveFlowServerVersion(fs, hasV9, hasIPFIX) == version &&
					config.FlowServerExcludedReason(fs) != "" {
					count++
				}
			}
		}
	}
	return count
}

// collectInstanceVersionCollectors walks ONE sampling instance's
// flow-servers and returns the deduplicated collector set for the requested
// export version, skipping flow-servers resolved to the other version. It
// also reports which address families (inet / inet6) the instance
// configured a collector for under this version, so the caller can scope the
// resulting ExportConfig to those families (#2462 attribution). This is the
// per-flow-server version binding that prevents double-export (#2136): the
// v9 resolver calls it with version=version9, the IPFIX resolver with
// version=version-ipfix, and a server appears in at most one of the two
// sets.
//
// #2462: this is now per-INSTANCE (was a global walk over every instance,
// which merged distinct instances into one collector set — the defect).

func collectInstanceVersionCollectors(inst *config.SamplingInstance, version string, hasV9, hasIPFIX bool) (collectors []CollectorConfig, servesInet, servesInet6 bool) {
	families := []struct {
		fam  *config.SamplingFamily
		isV6 bool
	}{
		{inst.FamilyInet, false},
		{inst.FamilyInet6, true},
	}
	for _, fe := range families {
		fam := fe.fam
		if fam == nil {
			continue
		}
		for _, fs := range fam.FlowServers {
			// A nil entry cannot be version-resolved (ResolveFlowServerVersion
			// dereferences fs.Version), so guard before it rather than relying
			// on the compiler's collection never holding one.
			if fs == nil {
				continue
			}
			if ResolveFlowServerVersion(fs, hasV9, hasIPFIX) != version {
				continue
			}
			// #8163: drop a flow-server that can never receive a record HERE,
			// where the collector list is BUILT — not downstream where the
			// failure is caught.
			//
			// dialCollectors treats a dial failure as fatal for the whole
			// group (it closes every socket opened so far and returns the
			// error), NewExporter propagates it out of the constructor, and
			// Daemon.reconcileFlowExporter's build loop `return`s on the FIRST
			// constructor error. So a single unusable flow-server disabled
			// NetFlow/IPFIX export for EVERY template/family group, not just
			// its own siblings — and on a boot with nothing previously running
			// it published the empty bundle, leaving export simply off.
			//
			// Catching it further down would not do. Making the daemon loop
			// `continue` would rescue the OTHER groups while still dropping
			// this collector's healthy siblings, and tolerating dial failures
			// inside dialCollectors would also swallow a well-formed collector
			// that is merely unreachable — a transient the #3742
			// build-before-swap design deliberately keeps fatal so the old
			// exporters stay up instead of being replaced by a degraded set.
			// The collectors excluded here are decidable from config and can
			// never succeed later, which is exactly what makes dropping them
			// safe.
			//
			// The verdict is the SHARED config.FlowServerExcludedReason, the
			// same predicate `show security flow monitoring` and
			// `show forwarding-options` annotate NOT INSTALLED (#7422), so the
			// exporter and the show surfaces cannot disagree about which
			// collectors are live. Two spellings would drift in opposite
			// directions: an exporter skipping what the renderer calls active
			// lies to the operator, and one dialling what the renderer calls
			// dead cries wolf.
			if reason := config.FlowServerExcludedReason(fs); reason != "" {
				slog.Warn("flowexport: skipping flow-server that cannot receive records",
					"instance", inst.Name, "address", fs.Address, "port", fs.Port,
					"version", version, "reason", reason)
				continue
			}
			addr := fs.Address
			if fs.Port > 0 {
				// net.JoinHostPort brackets an IPv6 literal
				// ([2001:db8::9]:4739) so net.ResolveUDPAddr /
				// net.Dial in transport.go can parse it. A plain
				// "%s:%d" leaves an IPv6 address unbracketed
				// (2001:db8::9:4739), which they cannot parse, so
				// IPv6 flow collectors never dial (#2183).
				addr = net.JoinHostPort(fs.Address, strconv.Itoa(fs.Port))
			}
			// Effective per-collector source-address (#3745): a
			// flow-server-nested source-address (fs.SourceAddress) is the
			// per-collector override and wins; else the family output-level
			// default (fam.SourceAddress); else the inline-jflow default.
			// Resolving here — instead of applying one family-wide value to
			// every collector — lets two same-family collectors each bind
			// their own configured source (the pre-#3745 last-writer-wins
			// bug bound all collectors to the last nested source).
			srcAddr := fs.SourceAddress
			if srcAddr == "" {
				srcAddr = fam.SourceAddress
			}
			if srcAddr == "" {
				srcAddr = fam.InlineJflowSourceAddress
			}
			tmpl := fs.Version9Template
			if version == config.FlowServerVersionIPFIX {
				tmpl = fs.VersionIPFIXTemplate
			}
			collectors = append(collectors, CollectorConfig{
				Address:       addr,
				SourceAddress: srcAddr,
				Template:      tmpl,
				IsV6:          fe.isV6,
			})
			if fe.isV6 {
				servesInet6 = true
			} else {
				servesInet = true
			}
		}
	}
	return dedupeCollectors(collectors), servesInet, servesInet6
}

// dedupeCollectors removes duplicate collector destinations (same
// address + source-address + referenced template — see collectorKey)
// in-place, preserving first-seen order. This is the dedup key, NOT the
// grouping key: grouping is by template name alone (groupCollectorsByTemplate).
func dedupeCollectors(collectors []CollectorConfig) []CollectorConfig {
	seen := make(map[string]bool)
	deduped := collectors[:0]
	for _, c := range collectors {
		key := collectorKey(c)
		if !seen[key] {
			seen[key] = true
			deduped = append(deduped, c)
		}
	}
	return deduped
}

// templateContext is the resolved per-template export parameters (the
// timeouts and the v9 field options) carried into every ExportConfig built
// for the collectors that referenced that template. #2461.
type templateContext struct {
	activeTimeout   time.Duration
	inactiveTimeout time.Duration
	refreshRate     time.Duration
	v9opts          V9TemplateOptions
	// includeFlowDir is the resolved `export-extension flow-dir` knob (#3270).
	// It is family-agnostic (set by both the v9 and IPFIX template-context
	// resolvers); the v9 path also mirrors it into v9opts.IncludeFlowDir for
	// the existing v9 template builder.
	includeFlowDir bool
}

// defaultTemplateContext is the timeout/refresh fallback used for a
// collector that referenced no template and when a referenced template
// name has no matching definition that overrides a field.
// #6769: the accepted range for the flow-export `seconds` knobs is
// config.MaxDurationSeconds — the same constant the schema typed leaves and the
// commit-time gate (validateFlowExportSecondsStrict) use, so no two layers can
// disagree about where the ceiling is.
//
// The defect the bound exists for: the compiler stores these as a plain `int`
// from `strconv.Atoi` with NO range check, and this file computed
// `time.Duration(n) * time.Second`. For a large enough n that multiply overflows
// int64 and WRAPS, and the wrapped value can be small and POSITIVE — which is
// the dangerous half, because `templateRefreshInterval` only rejects `<= 0`.
//
// gcd(1e9, 2^64) = 512, so the wrapped residues are multiples of 512 ns and the
// smallest positive one is exactly 512 ns: `template-refresh-rate seconds
// 20211507185753197` yields a 512 ns ticker, and 18446744074 yields 290 ms. The
// exporter then re-emits its templates thousands of times a second at every
// collector — a self-inflicted flood, and the reason this is a security issue
// rather than a cosmetic one.

// secondsToDuration converts a config `seconds` value, falling back for
// anything outside the accepted range.
//
// It replaces `if n > 0 { d = time.Duration(n) * time.Second }` at all three
// sites. Behaviour for a sane value is identical; what changes is that an
// out-of-range value now yields the DEFAULT instead of an overflowed one.
//
// Falling back rather than clamping to the maximum is deliberate: a value this
// far out of range is not an operator asking for 24h, it is a typo or a hostile
// config, and silently honouring it as "the largest thing we allow" would be
// inventing an intent. The default is what an absent knob already means.
func secondsToDuration(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 || int64(seconds) > config.MaxDurationSeconds {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// inactiveSecondsToDuration converts a config `flow-inactive-timeout` value
// (#19509). In addition to the #6769 upper-bound / non-positive guards, any
// positive value below config.MinFlowInactiveTimeoutSeconds (15s) falls back
// to fallback (15s): the daemon live-counter poll reads the userspace BPF
// session mirror whose counters refresh on a 10s nominal / 13s 2x-HA cycle
// (+ 1s poll), so shorter inactive timeouts falsely expire continuously active
// flows every cycle. Strict commit rejects 1..14s; this consumer backstop
// keeps leniently-loaded or peer-synced configs safe (#1960).
func inactiveSecondsToDuration(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 || int64(seconds) < config.MinFlowInactiveTimeoutSeconds || int64(seconds) > config.MaxDurationSeconds {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

func defaultTemplateContext() templateContext {
	return templateContext{
		activeTimeout:   60 * time.Second,
		inactiveTimeout: config.SecondsToDuration(int(config.MinFlowInactiveTimeoutSeconds), 15*time.Second),
		refreshRate:     60 * time.Second,
	}
}

// v9TemplateContext resolves one NetFlow v9 template definition into a
// templateContext. A zero/absent field keeps the default.
func v9TemplateContext(tmpl *config.NetFlowV9Template) templateContext {
	tc := defaultTemplateContext()
	if tmpl == nil {
		return tc
	}
	// #6769: range-checked. An untyped seconds value large enough to overflow
	// `time.Duration(n) * time.Second` used to wrap into a sub-second ticker.
	// #19509: flow-inactive-timeout also enforces MinFlowInactiveTimeoutSeconds.
	tc.activeTimeout = secondsToDuration(tmpl.FlowActiveTimeout, tc.activeTimeout)
	tc.inactiveTimeout = inactiveSecondsToDuration(tmpl.FlowInactiveTimeout, tc.inactiveTimeout)
	tc.refreshRate = secondsToDuration(tmpl.TemplateRefreshRate, tc.refreshRate)
	for _, ext := range tmpl.ExportExtensions {
		if ext == "flow-dir" {
			// #3270: flow-dir is applied again, derived in Go from the per-zone
			// sampling-direction (see ExportConfig.FlowDirectionIface). Set both the
			// v9 template toggle and the family-agnostic flag.
			tc.v9opts.IncludeFlowDir = true
			tc.includeFlowDir = true
		}
	}
	return tc
}

// ipfixTemplateContext resolves one IPFIX template definition into a
// templateContext. IPFIX has no v9 field options, but it honours the
// `export-extension flow-dir` knob (#3270) the same way version9 does.
func ipfixTemplateContext(tmpl *config.NetFlowIPFIXTemplate) templateContext {
	tc := defaultTemplateContext()
	if tmpl == nil {
		return tc
	}
	// #6769: range-checked. An untyped seconds value large enough to overflow
	// `time.Duration(n) * time.Second` used to wrap into a sub-second ticker.
	// #19509: flow-inactive-timeout also enforces MinFlowInactiveTimeoutSeconds.
	tc.activeTimeout = secondsToDuration(tmpl.FlowActiveTimeout, tc.activeTimeout)
	tc.inactiveTimeout = inactiveSecondsToDuration(tmpl.FlowInactiveTimeout, tc.inactiveTimeout)
	tc.refreshRate = secondsToDuration(tmpl.TemplateRefreshRate, tc.refreshRate)
	for _, ext := range tmpl.ExportExtensions {
		if ext == "flow-dir" {
			tc.includeFlowDir = true
		}
	}
	return tc
}

// sortedInstanceNames returns the sampling-instance names in deterministic
// (lexical) order so the resolved exporter wiring is restart-stable (#2462).
// Killing the Go-map-iteration order is half of the determinism fix; the
// other half is per-instance rate selection (no more first-nonzero
// map-order-dependent global rate).
func sortedInstanceNames(fo *config.ForwardingOptionsConfig) []string {
	names := make([]string, 0, len(fo.Sampling.Instances))
	for name := range fo.Sampling.Instances {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// collectorGroupKey is the grouping identity of an ExportConfig: the template
// a collector referenced AND the address family it was configured under
// (#2461 + #6811).
//
// Family belongs in the key because it is what makes the hot path a GATE
// rather than a SEARCH. With family in the key every group is single-family by
// construction, so the per-record work is one comparison against a precomputed
// group flag; keeping template-only groups and filtering conns per record
// would put a collector scan on the export path for every flow.
type collectorGroupKey struct {
	Template string
	IsV6     bool
}

// narrowToSurvivingFamilies9172 narrows an instance's family flags to the
// families that still have a template group AFTER the undefined-template drop
// in both resolvers (#9172, V076).
//
// collectInstanceVersionCollectors derives ServesInet / ServesInet6 from every
// eligible flow-server, and the resolvers then drop a group whose template is
// not defined. So an instance whose only inet6 group named an undefined
// template still claimed ServesInet6: an IPv6 record passed the instance-level
// gate, consumed a 1-in-N slot on the instance's shared counter, found no inet6
// group, and was exported nowhere. The surviving inet group's effective rate
// was diluted below the configured 1-in-N -- the rate an IPFIX collector is
// told by the #3748 sampler Options record and uses to scale volume (NetFlow v9
// carries no such record, but its records were diluted the same way) --
// exactly what the ServesInet/ServesInet6 contract exists to prevent
// ("a record of a family the instance does not serve must not consume a 1-in-N
// sampling slot"). Reachable on the tolerant load / peer-sync population; the
// strict commit gate rejects an undefined template reference.
func narrowToSurvivingFamilies9172(keys []collectorGroupKey, servesInet, servesInet6 bool, defined func(string) bool) (bool, bool) {
	var inet, inet6 bool
	for _, k := range keys {
		if k.Template != "" && !defined(k.Template) {
			continue
		}
		if k.IsV6 {
			inet6 = true
		} else {
			inet = true
		}
	}
	return servesInet && inet, servesInet6 && inet6
}

// groupCollectorsByTemplateAndFamily partitions the deduplicated collector list
// into one slice per (template, address-family) pair, returning the group keys
// sorted deterministically. The empty Template holds collectors that referenced
// no template (the default group).
//
// Determinism (#2461): the group order and the per-group collector order are
// stable across process restarts, killing the Go-map-iteration nondeterminism
// that let a collector silently flip between templates. IsV6 is the secondary
// sort key so the ordering stays total.
//
// #6811: this used to key on template alone. Both families were merged into one
// collector slice before grouping, so a single instance configured with
// `family inet { flow-server A }` and `family inet6 { flow-server B }` produced
// ONE group holding A and B, and every export to that group reached both — IPv4
// records to the IPv6-only collector and vice versa.
func groupCollectorsByTemplateAndFamily(collectors []CollectorConfig) ([]collectorGroupKey, map[collectorGroupKey][]CollectorConfig) {
	groups := make(map[collectorGroupKey][]CollectorConfig)
	for _, c := range collectors {
		k := collectorGroupKey{Template: c.Template, IsV6: c.IsV6}
		groups[k] = append(groups[k], c)
	}
	keys := make([]collectorGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Template != keys[j].Template {
			return keys[i].Template < keys[j].Template
		}
		return !keys[i].IsV6 && keys[j].IsV6
	})
	for _, k := range keys {
		cs := groups[k]
		sort.Slice(cs, func(i, j int) bool {
			if cs[i].Address != cs[j].Address {
				return cs[i].Address < cs[j].Address
			}
			return cs[i].SourceAddress < cs[j].SourceAddress
		})
		groups[k] = cs
	}
	return keys, groups
}

// ResolveV9TemplateGroups resolves the NetFlow v9 export configuration into
// one ExportConfig per referenced template (#2461). Each group carries the
// timeouts / field options of the template its collectors actually
// referenced, instead of broadcasting the first map-iteration template to
// every collector. A collector referencing no template lands in the default
// group, which uses the lone configured template's parameters when there is
// exactly one (the common single-template case, unchanged behavior), else
// the built-in defaults. A collector referencing a template that is not
// defined is DROPPED (the strict commit-time gate
// validateFlowServerTemplateReferencesStrict rejects it on commit; this is
// the lenient-load backstop — export nothing for that collector rather than
// the wrong template). All groups share one sampleCounter so 1-in-N
// sampling stays global. Returns nil when no v9 export is configured.
func ResolveV9TemplateGroups(svc *config.ServicesConfig, fo *config.ForwardingOptionsConfig) []*ExportConfig {
	if fo == nil || fo.Sampling == nil || len(fo.Sampling.Instances) == 0 {
		return nil
	}
	// #2129: a NetFlow v9 exporter must only start when `services
	// flow-monitoring version9` is configured.
	if svc == nil || svc.FlowMonitoring == nil || svc.FlowMonitoring.Version9 == nil {
		return nil
	}

	hasIPFIX := svc.FlowMonitoring.VersionIPFIX != nil
	defined := svc.FlowMonitoring.Version9.Templates
	// defaultCtx: when exactly one template is defined, an unreferenced
	// collector inherits it (preserves the pre-#2461 single-template case);
	// with zero or multiple templates it uses the built-in defaults.
	defaultCtx := defaultTemplateContext()
	if len(defined) == 1 {
		for _, tmpl := range defined {
			defaultCtx = v9TemplateContext(tmpl)
		}
	}

	var out []*ExportConfig
	// #2462: iterate instances in deterministic order; each instance is an
	// independent export policy (own collectors, own rate, own counter).
	for _, instName := range sortedInstanceNames(fo) {
		inst := fo.Sampling.Instances[instName]
		if inst == nil {
			continue
		}
		// #2136 per-flow-server version binding: collect only THIS instance's
		// flow-servers bound to NetFlow v9.
		instanceStats := &SamplingStats{}
		collectors, servesInet, servesInet6 := collectInstanceVersionCollectors(inst, config.FlowServerVersion9, true, hasIPFIX)
		if len(collectors) == 0 {
			continue
		}
		rate := inst.InputRate
		shared := &atomic.Uint64{} // per-INSTANCE counter (#2462)
		keys, groups := groupCollectorsByTemplateAndFamily(collectors)
		servesInet, servesInet6 = narrowToSurvivingFamilies9172(keys, servesInet, servesInet6,
			func(name string) bool { _, ok := defined[name]; return ok })
		for _, key := range keys {
			name := key.Template
			ctx := defaultCtx
			if name != "" {
				tmpl, ok := defined[name]
				if !ok {
					// Undefined reference: drop (the strict gate rejects on
					// commit; lenient load exports nothing for these collectors).
					continue
				}
				ctx = v9TemplateContext(tmpl)
			}
			out = append(out, &ExportConfig{
				Collectors:          groups[key],
				InstanceName:        instName,
				TemplateName:        name,
				GroupIsV6:           key.IsV6,
				FlowActiveTimeout:   ctx.activeTimeout,
				FlowInactiveTimeout: ctx.inactiveTimeout,
				TemplateRefreshRate: ctx.refreshRate,
				V9TemplateOpts:      ctx.v9opts,
				IncludeFlowDir:      ctx.includeFlowDir,
				SamplingRate:        rate,
				ServesInet:          servesInet,
				ServesInet6:         servesInet6,
				sampleCounter:       shared,
				samplingStats:       instanceStats,
			})
		}
	}
	return out
}

// ResolveIPFIXTemplateGroups is the IPFIX equivalent of
// ResolveV9TemplateGroups (#2461). Returns nil when no IPFIX export is
// configured.
func ResolveIPFIXTemplateGroups(svc *config.ServicesConfig, fo *config.ForwardingOptionsConfig) []*ExportConfig {
	if fo == nil || fo.Sampling == nil || len(fo.Sampling.Instances) == 0 {
		return nil
	}
	if svc == nil || svc.FlowMonitoring == nil || svc.FlowMonitoring.VersionIPFIX == nil {
		return nil
	}

	hasV9 := svc.FlowMonitoring.Version9 != nil
	defined := svc.FlowMonitoring.VersionIPFIX.Templates
	defaultCtx := defaultTemplateContext()
	if len(defined) == 1 {
		for _, tmpl := range defined {
			defaultCtx = ipfixTemplateContext(tmpl)
		}
	}

	var out []*ExportConfig
	for _, instName := range sortedInstanceNames(fo) {
		inst := fo.Sampling.Instances[instName]
		if inst == nil {
			continue
		}
		instanceStats := &SamplingStats{}
		collectors, servesInet, servesInet6 := collectInstanceVersionCollectors(inst, config.FlowServerVersionIPFIX, hasV9, true)
		if len(collectors) == 0 {
			continue
		}
		rate := inst.InputRate
		shared := &atomic.Uint64{} // per-INSTANCE counter (#2462)
		keys, groups := groupCollectorsByTemplateAndFamily(collectors)
		servesInet, servesInet6 = narrowToSurvivingFamilies9172(keys, servesInet, servesInet6,
			func(name string) bool { _, ok := defined[name]; return ok })
		for _, key := range keys {
			name := key.Template
			ctx := defaultCtx
			if name != "" {
				tmpl, ok := defined[name]
				if !ok {
					continue
				}
				ctx = ipfixTemplateContext(tmpl)
			}
			out = append(out, &ExportConfig{
				Collectors:          groups[key],
				InstanceName:        instName,
				TemplateName:        name,
				GroupIsV6:           key.IsV6,
				FlowActiveTimeout:   ctx.activeTimeout,
				FlowInactiveTimeout: ctx.inactiveTimeout,
				TemplateRefreshRate: ctx.refreshRate,
				IncludeFlowDir:      ctx.includeFlowDir,
				SamplingRate:        rate,
				ServesInet:          servesInet,
				ServesInet6:         servesInet6,
				sampleCounter:       shared,
				samplingStats:       instanceStats,
			})
		}
	}
	return out
}

// BuildExportConfig resolves config types into a single NetFlow v9
// ExportConfig. It returns the FIRST group (deterministically the
// default/empty-template group, else the lowest template name; and within a
// template, inet before inet6) and is retained for TESTS that want a single
// aggregate config — it has no production callers. The daemon uses
// ResolveV9TemplateGroups so each collector gets its referenced template
// (#2461). Returns nil if no flow export is configured.
//
// #6811: groups are keyed on template AND address family, so for a
// multi-family instance this returns only ONE family's collectors. A caller
// that needs every collector must iterate ResolveV9TemplateGroups.
func BuildExportConfig(svc *config.ServicesConfig, fo *config.ForwardingOptionsConfig) *ExportConfig {
	groups := ResolveV9TemplateGroups(svc, fo)
	if len(groups) == 0 {
		return nil
	}
	return groups[0]
}

// BuildIPFIXExportConfig is the IPFIX equivalent of BuildExportConfig,
// including the #6811 single-family caveat.
func BuildIPFIXExportConfig(svc *config.ServicesConfig, fo *config.ForwardingOptionsConfig) *ExportConfig {
	groups := ResolveIPFIXTemplateGroups(svc, fo)
	if len(groups) == 0 {
		return nil
	}
	return groups[0]
}

// BuildSamplingZones builds, per address family, a map of zone ID to
// sampling direction flags (#14608). For each zone and family, it checks
// whether any interface in that zone has that family's sampling input or
// output enabled on its unit: `family inet sampling` selects IPv4 flows
// only and `family inet6 sampling` selects IPv6 flows only. When no
// interface sampling is configured in any family, both maps stay nil
// (export-all). Once any family is sampled, a family sampled nowhere
// gets a non-nil empty map and fails closed; a non-nil empty family map
// also results from a sampled interface referenced through an absent
// unit, which must fail closed rather than widen to export-all.
func BuildSamplingZones(cfg *config.Config, zoneIDs map[string]uint32) FamilySamplingDirs {
	var result FamilySamplingDirs
	for zoneName, zone := range cfg.Security.Zones {
		// A nil zone value is reachable on the tolerant/programmatic/
		// HA-peer-sync config path (the same nil-slot invariant the
		// dataplane SSOT defends). Skip it, otherwise the zone.Interfaces
		// deref below panics the flow-export apply path (#3492).
		if zone == nil {
			continue
		}
		zid32, ok := zoneIDs[zoneName]
		if !ok || zid32 == 0 {
			continue
		}
		// #16557: records carry the low 16 bits of the u32 zone id.
		zid := uint16(zid32)
		var dir4, dir6 SamplingDir
		for _, ifaceRef := range zone.Interfaces {
			physName, unitNum, ok := parseIfaceRef(ifaceRef)
			if !ok {
				// A malformed unit suffix (non-numeric, signed, empty, or
				// trailing junk) used to be silently coerced to the wrong
				// unit (or unit 0). Warn once and skip rather than enable
				// sampling on a bogus unit (#2463).
				slog.Warn("flowexport: skipping malformed sampling-interface reference",
					"zone", zoneName, "interface", ifaceRef)
				continue
			}
			ifCfg, ok := cfg.Interfaces.Interfaces[physName]
			if !ok || ifCfg == nil {
				// comma-ok checks key-presence, not value-non-nil; a
				// (nil, true) entry would panic on ifCfg.Units below.
				continue
			}
			unit, ok := ifCfg.Units[unitNum]
			if !ok || unit == nil {
				// A well-formed zone ref can survive tolerant loading even
				// though its logical unit is absent. If sampling of either
				// family is enabled on another unit of this interface,
				// retain an explicit empty restriction for BOTH families
				// (the absent unit's family flags are unknowable — the
				// pre-#14608 single-map behaviour denied all families
				// here) so SampledForOpen cannot interpret the filtered
				// result as export-all.
				if interfaceHasSampling(ifCfg) {
					if result.V4 == nil {
						result.V4 = make(map[uint16]SamplingDir)
					}
					if result.V6 == nil {
						result.V6 = make(map[uint16]SamplingDir)
					}
				}
				continue
			}
			var idir4, idir6 SamplingDir
			if unit.SamplingV4Input {
				dir4.Input = true
				idir4.Input = true
			}
			if unit.SamplingV4Output {
				dir4.Output = true
				idir4.Output = true
			}
			if unit.SamplingV6Input {
				dir6.Input = true
				idir6.Input = true
			}
			if unit.SamplingV6Output {
				dir6.Output = true
				idir6.Output = true
			}
			// #15230: record the per-interface selection under the
			// authored ref as written in the zone (normalised to
			// name.unit), so SampledForOpen can test the record's
			// own interface instead of OR-ing the whole zone.
			key := canonicalIfaceRef(ifaceRef)
			if idir4.Input || idir4.Output {
				if result.IfacesV4 == nil {
					result.IfacesV4 = make(map[string]SamplingDir)
				}
				cur := result.IfacesV4[key]
				cur.Input = cur.Input || idir4.Input
				cur.Output = cur.Output || idir4.Output
				result.IfacesV4[key] = cur
			}
			if idir6.Input || idir6.Output {
				if result.IfacesV6 == nil {
					result.IfacesV6 = make(map[string]SamplingDir)
				}
				cur := result.IfacesV6[key]
				cur.Input = cur.Input || idir6.Input
				cur.Output = cur.Output || idir6.Output
				result.IfacesV6[key] = cur
			}
		}
		if dir4.Input || dir4.Output {
			if result.V4 == nil {
				result.V4 = make(map[uint16]SamplingDir)
			}
			result.V4[zid] = dir4
		}
		if dir6.Input || dir6.Output {
			if result.V6 == nil {
				result.V6 = make(map[uint16]SamplingDir)
			}
			result.V6[zid] = dir6
		}
	}
	// #14608 global rule: interface sampling is a per-family SELECTION.
	// Once sampling is configured for ANY family, a family with no
	// sampling anywhere is NOT unrestricted — its flows were never
	// selected, so it fails closed with an explicit empty map (deny in
	// every zone). Only a config with no interface sampling at all keeps
	// both maps nil, which is the documented export-all.
	if result.V4 != nil || result.V6 != nil {
		if result.V4 == nil {
			result.V4 = make(map[uint16]SamplingDir)
		}
		if result.V6 == nil {
			result.V6 = make(map[uint16]SamplingDir)
		}
		// #15230: a family under restriction but with no sampled
		// interface gets a non-nil empty iface map too, so the
		// per-interface gate fails closed rather than falling back
		// to zone semantics for that family.
		if result.IfacesV4 == nil {
			result.IfacesV4 = make(map[string]SamplingDir)
		}
		if result.IfacesV6 == nil {
			result.IfacesV6 = make(map[string]SamplingDir)
		}
	}
	return result
}

func interfaceHasSampling(ifCfg *config.InterfaceConfig) bool {
	for _, unit := range ifCfg.Units {
		if unit != nil && (unit.SamplingV4Input || unit.SamplingV4Output ||
			unit.SamplingV6Input || unit.SamplingV6Output) {
			return true
		}
	}
	return false
}

// zoneSelected reports whether the per-zone sampling directions for the
// flow's own family admit it (#3270, per-family since #14608): the
// ingress zone carries sampling input or the egress zone sampling
// output. A nil zone map is unrestricted; a non-nil map with no match
// denies. Ingress wins ties in FlowDirectionIface, which duplicates
// this zone leg inline (it needs WHICH leg matched, not a boolean).
func (ec *ExportConfig) zoneSelected(inZone, outZone uint16, isIPv6 bool) bool {
	dirs := ec.SamplingZones.dirsFor(isIPv6)
	if dirs == nil {
		return true
	}
	if d, ok := dirs[inZone]; ok && d.Input {
		return true
	}
	if d, ok := dirs[outZone]; ok && d.Output {
		return true
	}
	return false
}

// eligible reports whether the zone/interface selection admits the
// record before the 1-in-N counter (#15230). When per-interface data
// exists for the family it is authoritative: the ingress interface must
// carry sampling input or the egress interface sampling output. A record
// naming no interface at all (unresolved ifindexes) carries no interface
// identity to gate on, so the zone maps decide; a record that names an
// unsampled interface fails closed. Without per-interface data the zone
// maps decide exactly as before.
func (ec *ExportConfig) eligible(inZone, outZone uint16, isIPv6 bool, inIface, outIface string) bool {
	if ec.SamplingZones.ifacesFor(isIPv6) != nil {
		if d, ok := ec.SamplingZones.sampledInterface(inIface, isIPv6); ok && d.Input {
			return true
		}
		if d, ok := ec.SamplingZones.sampledInterface(outIface, isIPv6); ok && d.Output {
			return true
		}
		if inIface == "" && outIface == "" {
			// Fall through to zone semantics below.
		} else {
			return false
		}
	}
	return ec.zoneSelected(inZone, outZone, isIPv6)
}

// strictEligible is the test-only strict gate (#15946 arm 1): like
// eligible, but a nameless record under a per-interface restriction
// fails closed instead of falling back to zone semantics. Production
// never calls it; it exists so tests can pin the strict contract
// without a production-dead exported gate.
func (ec *ExportConfig) strictEligible(inZone, outZone uint16, isIPv6 bool, inIface, outIface string) bool {
	if ec.SamplingZones.ifacesFor(isIPv6) != nil {
		if d, ok := ec.SamplingZones.sampledInterface(inIface, isIPv6); ok && d.Input {
			return true
		}
		if d, ok := ec.SamplingZones.sampledInterface(outIface, isIPv6); ok && d.Output {
			return true
		}
		return false
	}
	return ec.zoneSelected(inZone, outZone, isIPv6)
}

func (ec *ExportConfig) sampleAfterEligible() bool {
	stats := ec.stats()
	stats.evaluated.Add(1)
	selected := true
	if ec.SamplingRate > 1 {
		n := ec.counter().Add(1)
		selected = n%uint64(ec.SamplingRate) == 0
	}
	if selected {
		stats.selected.Add(1)
	}
	return selected
}

// sampled reports whether this instance selected the flow, consuming
// exactly one sampling slot when eligible. A denied record never
// advances the 1-in-N counter and counts as zone-filtered.
func (ec *ExportConfig) sampled(inZone, outZone uint16, isIPv6 bool, inIface, outIface string) bool {
	if !ec.eligible(inZone, outZone, isIPv6, inIface, outIface) {
		ec.stats().zoneFiltered.Add(1)
		return false
	}
	return ec.sampleAfterEligible()
}

// SampledForOpen reports whether this instance selected a newly opened
// flow, consuming exactly one sampling slot at SESSION_OPEN. Callers
// persist the open decision by tracking the flow; the close then
// exports only what the tracker reports as sampled and consumes no
// second slot (except the #16742 SampledForClose fallback when no
// open was recorded).
func (ec *ExportConfig) SampledForOpen(inZone, outZone uint16, isIPv6 bool, inIface, outIface string) bool {
	return ec.sampled(inZone, outZone, isIPv6, inIface, outIface)
}

// SampledForClose is the #16742 close-time fallback: when no exporter
// of this instance recorded an open for a flow (RG failover with no
// CREATE on the promoted node, exporter replacement, or a lost
// SESSION_OPEN), the close makes the instance's one 1-in-N decision
// here instead of exporting nothing. Semantically identical to
// SampledForOpen; kept as a separate name so close-fallback
// evaluations are distinguishable in SamplingStats review.
func (ec *ExportConfig) SampledForClose(inZone, outZone uint16, isIPv6 bool, inIface, outIface string) bool {
	return ec.sampled(inZone, outZone, isIPv6, inIface, outIface)
}

// FlowDirectionIface derives the NetFlow/IPFIX flowDirection (IE 61)
// for a flow from the per-zone/per-interface sampling-direction
// configuration for the flow's own address family (#3270, per-family
// since #14608, per-interface since #15230). Ingress wins ties.
func (ec *ExportConfig) FlowDirectionIface(inZone, outZone uint16, isIPv6 bool, inIface, outIface string) uint8 {
	if ec.SamplingZones.ifacesFor(isIPv6) != nil && (inIface != "" || outIface != "") {
		if d, ok := ec.SamplingZones.sampledInterface(inIface, isIPv6); ok && d.Input {
			return 0
		}
		if d, ok := ec.SamplingZones.sampledInterface(outIface, isIPv6); ok && d.Output {
			return 1
		}
		// #15946 arm 2: one-leg — fall back to egress zone direction.
		if d, ok := ec.SamplingZones.dirsFor(isIPv6)[outZone]; ok && d.Output {
			return 1
		}
		return 0
	}
	// Zone leg: ingress input wins, else egress output, else ingress.
	dirs := ec.SamplingZones.dirsFor(isIPv6)
	if d, ok := dirs[inZone]; ok && d.Input {
		return 0
	}
	if d, ok := dirs[outZone]; ok && d.Output {
		return 1
	}
	return 0
}

// ServesFamily reports whether this instance's ExportConfig should handle a
// flow of the given address family (#2462). An instance that configured only
// inet collectors must not export an IPv6 flow (and vice versa) — that is the
// control-plane attribution that keeps two family-disjoint instances
// isolated. An ExportConfig is only ever built for a version the instance has
// at least one collector for, so at least one of ServesInet / ServesInet6 is
// always true here.
func (ec *ExportConfig) ServesFamily(isIPv6 bool) bool {
	if isIPv6 {
		return ec.ServesInet6
	}
	return ec.ServesInet
}

// counter returns the shared 1-in-N counter, lazily allocating a private
// one for a hand-built ExportConfig that the resolver did not wire. The
// sync.Once converges a concurrent first-call race on a single counter.
func (ec *ExportConfig) counter() *atomic.Uint64 {
	ec.counterOnce.Do(func() {
		if ec.sampleCounter == nil {
			ec.sampleCounter = &atomic.Uint64{}
		}
	})
	return ec.sampleCounter
}

// parseIfaceRef splits an interface reference into its physical name and
// logical unit, returning ok=false for a malformed unit suffix.
//
// A bare reference with no dot (e.g. "ge-0/0/0", "enp6s0") is a legitimate
// config form and maps to the implicit unit 0 — the parser stores zone
// interface tokens verbatim and a unit-less reference is valid Junos
// grammar, so it returns (ref, 0, true).
//
// A reference WITH a dot splits on the FINAL dot and the suffix after it
// must be a clean decimal unit number parsed by strconv.Atoi. Anything
// strconv.Atoi rejects — a non-numeric suffix ("foo"), trailing junk
// ("1abc2"), an empty suffix ("ge-0/0/0."), a sign or leading/trailing
// space ("-1", " 1") — returns ok=false so the caller can warn and skip
// rather than silently sample the wrong unit. The previous
// digit-accumulation scan accepted all of these: "1abc2" became unit 12,
// "foo" became unit 0, "-1" became unit 1.
func parseIfaceRef(ref string) (name string, unit int, ok bool) {
	dot := strings.LastIndexByte(ref, '.')
	if dot < 0 {
		// No unit suffix — implicit unit 0 (valid bare-name form).
		return ref, 0, true
	}
	suffix := ref[dot+1:]
	// Reject an empty suffix and any leading sign or space up front:
	// strconv.Atoi would accept "+1"/"-1" and return a signed value, but a
	// Junos unit number is an unsigned decimal with no sign or whitespace.
	if suffix == "" || suffix[0] < '0' || suffix[0] > '9' {
		return ref[:dot], 0, false
	}
	u, err := strconv.Atoi(suffix)
	if err != nil || u < 0 {
		return ref[:dot], 0, false
	}
	return ref[:dot], u, true
}

// FlowRecord holds the data for a single flow, shared by the NetFlow v9
// and IPFIX encoders.
type FlowRecord struct {
	SrcIP     net.IP
	DstIP     net.IP
	SrcPort   uint16
	DstPort   uint16
	Protocol  uint8
	TOS       uint8
	TCPFlags  uint8
	Direction uint8
	// DirectionSet records that Direction was caller-set (incl. the
	// ingress value 0): the drain must not re-derive it (#17845). Never
	// encoded on the wire.
	DirectionSet bool
	InIf         uint32
	OutIf        uint32
	Packets      uint64
	Bytes        uint64
	// #3746: RFC 5103 biflow reverse (server→client) volume. Encoded ONLY by
	// the IPFIX exporter as the reverse Information Elements
	// reversePacketDeltaCount / reverseOctetDeltaCount under PEN 29305; NetFlow
	// v9 has no standard reverse element and leaves these unused (v9 exports the
	// initiator-direction volume only — see pkg/flowexport/README.md).
	RevPackets uint64
	RevBytes   uint64
	StartTime  time.Time
	EndTime    time.Time
	SrcMask    uint8
	DstMask    uint8
	IsIPv6     bool
	// #2526: post-NAT (translated) tuple — RFC 5103 / RFC 8158. These are
	// ALWAYS populated by ExportSessionClose: when the flow carried no NAT
	// the converter copies the pre-NAT tuple here (post == pre), matching
	// Junos/vSRX behaviour where the post-NAT IPFIX/NetFlow fields are
	// non-optional template fields present in every record.
	NATSrcIP   net.IP
	NATDstIP   net.IP
	NATSrcPort uint16
	NATDstPort uint16
	// #16754: open-time attribution snapshot for tracker records. InZone/
	// OutZone are the sampling zone ids and InIface/OutIface the interface
	// names the daemon saw at SESSION_OPEN; collectDueExports derives the
	// record Direction from them (via ExportConfig.FlowDirectionIface)
	// when the template left Direction unset. Never encoded on the wire.
	InZone   uint16
	OutZone  uint16
	InIface  string
	OutIface string
	// #19588: IPFIX RFC 5102/6759 metadata enrichment fields.
	NextHopIP       net.IP // ipNextHopIPv4Address (IE 15) / ipNextHopIPv6Address (IE 62)
	SrcAS           uint32 // bgpSourceAsNumber (IE 16)
	DstAS           uint32 // bgpDestinationAsNumber (IE 17)
	IngressVRFID    uint32 // ingressVRFID (IE 234)
	FlowEndReason   uint8  // flowEndReason (IE 136)
	FirewallEvent   uint8  // firewallEvent (IE 233)
	ApplicationID   uint32 // applicationId (IE 95, RFC 6759 4-byte engine+selector)
	ApplicationName string // applicationName (IE 96)
}

// SessionCloseData holds parsed session data for flow export.
type SessionCloseData struct {
	SrcIP    net.IP
	DstIP    net.IP
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
	IsIPv6   bool
	// #2526: post-NAT translated tuple parsed from the SESSION_CLOSE event's
	// NATSrcAddr/NATDstAddr by the daemon callback. A nil/unspecified NAT IP
	// (or zero port) means the dataplane reported no translation for that
	// half of the tuple; ExportSessionClose then falls back to the pre-NAT
	// value so the exported post-NAT field equals the pre-NAT field.
	NATSrcIP   net.IP
	NATDstIP   net.IP
	NATSrcPort uint16
	NATDstPort uint16
	// #2749: ingress ifindex (SNMP ifIndex) carried on the SESSION_CLOSE
	// wire frame ([128:132], stamped by the dataplane in #2615). The
	// exporter writes it into the re-introduced NetFlow IE 10 / IPFIX
	// ingressInterface field. 0 means the dataplane could not attribute an
	// ingress interface (the collector then sees ifIndex 0, the
	// conventional "unknown interface" value).
	InIf uint32
	// #2749: class-of-service / egress-interface attribution carried on the
	// SESSION_CLOSE wire frame's [144:152] block. TOS is the IP ToS byte
	// (DSCP<<2) observed on the forward direction → NetFlow srcTos (IE 5) /
	// IPFIX ipClassOfService. TCPFlags is the cumulative TCP control bits →
	// NetFlow tcpFlags (IE 6) / IPFIX tcpControlBits. OutIf is the egress SNMP
	// ifIndex → NetFlow OutputSNMP (IE 14) / IPFIX egressInterface. 0 means the
	// dataplane reported no value (collector "unknown" sentinel).
	TOS      uint8
	TCPFlags uint8
	OutIf    uint32
	// Direction is the NetFlow/IPFIX flowDirection (IE 61) derived in the
	// daemon callback from the per-zone sampling-direction via
	// ExportConfig.FlowDirectionIface (#3270): 0 = ingress, 1 = egress. It is
	// always computed but only encoded by a group whose template enabled
	// `export-extension flow-dir` (IncludeFlowDir).
	Direction uint8
	// #16754: zone/interface attribution for tracker-record Direction
	// derivation at drain time; unused on the close path itself.
	InZone, OutZone   uint16
	InIface, OutIface string
	// #19588: optional IPFIX metadata overrides.
	NextHopIP       net.IP
	SrcAS           uint32
	DstAS           uint32
	IngressVRFID    uint32
	FlowEndReason   uint8
	FirewallEvent   uint8
	ApplicationID   uint32
	ApplicationName string
}

// flowStartTime resolves a flow's reported StartTime from its creation stamp.
//
// A valid `Created` value is the measured session-creation instant. When that
// stamp is absent (including synthesized close records from clear-session,
// HA purge/promotion, and tunnel purge), packet counts cannot recover the
// actual start; report a zero-duration flow at its close time instead of
// presenting a heuristic as measured data. The bool reports a missing stamp
// so exporters can retain their EstimatedDurations counter.
func flowStartTime(rec logging.EventRecord) (time.Time, bool, bool) {
	if rec.Created > 0 {
		// #2853: combine the integer Unix second (rec.Created) with the
		// sub-second nanosecond remainder (rec.CreatedNanos, carried on the
		// [44:48] wire slot) so the StartTime keeps millisecond resolution.
		// Pre-#2853 this truncated to the whole second, collapsing every flow
		// opened in the same second onto one start instant and flattening
		// IPFIX flowStartMilliseconds for short flows.
		// Clamp malformed wire values before time.Unix can normalize a value
		// >= 1e9 into the next second. The logging package counts each bad
		// value so producer incompatibility is observable.
		nanos := logging.ClampCreatedNanos(rec.CreatedNanos)
		created := time.Unix(int64(rec.Created), int64(nanos))
		// Guard against a created stamp at or after the close time (clock skew
		// across the monotonic→wall conversion): clamp to the EndTime so the
		// flow never reports a negative duration.
		if created.After(rec.Time) {
			return rec.Time, false, true
		}
		return created, false, false
	}
	return rec.Time, true, false
}

// resolvePostNAT returns the post-NAT tuple for a flow record, falling back
// to the pre-NAT 5-tuple for any half the dataplane did not translate
// (#2526). The post-NAT IPFIX/NetFlow fields are non-optional template
// fields, so every record MUST carry them; when no NAT applied we export
// post == pre (Junos/vSRX behaviour) rather than zeros, so a collector
// always sees a usable translated tuple and a NAT'd flow is distinguishable
// from a non-NAT'd flow by post != pre.
//
// A NAT IP is treated as "absent" when it is nil or the unspecified address
// (the dataplane fills 0.0.0.0 / :: when it has no translation to report); a
// NAT port is treated as absent when zero. The address and port fall back
// independently so a flow with only address translation (or only port
// translation) reports the translated half and the pre-NAT other half.
func resolvePostNAT(srcIP, dstIP net.IP, srcPort, dstPort uint16,
	natSrcIP, natDstIP net.IP, natSrcPort, natDstPort uint16,
) (rSrcIP, rDstIP net.IP, rSrcPort, rDstPort uint16) {
	rSrcIP = srcIP
	if !natIPAbsent(natSrcIP) {
		rSrcIP = natSrcIP
	}
	rDstIP = dstIP
	if !natIPAbsent(natDstIP) {
		rDstIP = natDstIP
	}
	rSrcPort = srcPort
	if natSrcPort != 0 {
		rSrcPort = natSrcPort
	}
	rDstPort = dstPort
	if natDstPort != 0 {
		rDstPort = natDstPort
	}
	return
}

// natIPAbsent reports whether a parsed NAT IP carries no usable translation:
// nil, or the unspecified address (0.0.0.0 / ::), which the dataplane emits
// when the flow was not address-translated on that half.
func natIPAbsent(ip net.IP) bool {
	return ip == nil || ip.IsUnspecified()
}

func collectorKey(c CollectorConfig) string {
	// #6811: family is part of the identity. The same address+source+template
	// configured under BOTH families is two distinct destinations-with-family,
	// not one duplicate: collapsing them would silently drop one family's
	// export to a collector the operator explicitly configured for both.
	fam := "4"
	if c.IsV6 {
		fam = "6"
	}
	return c.Address + "\x00" + c.SourceAddress + "\x00" + c.Template + "\x00" + fam
}
