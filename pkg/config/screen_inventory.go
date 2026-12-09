package config

import "fmt"

// Screen inventory presentation (#3327).
//
// REST (`GET /api/v1/security/screen`) and gRPC (`GetScreen`) both expose a
// structured inventory of the configured screen profiles. Before #3327 each
// API carried its own byte-identical copy of the enabled-checks helper, and
// both copies omitted several checks the compiler and userspace dataplane
// fully enforce (port-scan, ip-sweep, the source/destination session limits,
// and the ICMP-fragment check) plus every numeric threshold. An operator or
// controller reading structured state could therefore believe those screens
// were absent even when configured and active, and could never read the
// configured threshold values.
//
// ScreenChecks and ScreenThresholds are the single source of truth consumed by
// both APIs, so the inventory can never again drift from the enforced set. The
// presence set returned by ScreenChecks is kept a superset of the checks
// buildScreenSnapshots (pkg/dataplane/userspace/screens.go) feeds to the
// dataplane: every enforced check has an inventory entry.

// Screen check name constants. These are the stable wire/JSON tokens emitted in
// the REST/gRPC screen inventory `checks` list. Threshold-bearing checks reuse
// the same token as the key in the ScreenThresholds map.
const (
	ScreenCheckSynFlood                = "syn-flood"
	ScreenCheckLand                    = "land"
	ScreenCheckWinNuke                 = "winnuke"
	ScreenCheckSynFrag                 = "syn-frag"
	ScreenCheckSynFin                  = "syn-fin"
	ScreenCheckTCPNoFlag               = "tcp-no-flag"
	ScreenCheckFinNoAck                = "fin-no-ack"
	ScreenCheckPingDeath               = "ping-death"
	ScreenCheckICMPFlood               = "icmp-flood"
	ScreenCheckUDPFlood                = "udp-flood"
	ScreenCheckSourceRouteOption       = "source-route-option"
	ScreenCheckTearDrop                = "tear-drop"
	ScreenCheckICMPFragment            = "icmp-fragment"
	ScreenCheckPortScan                = "port-scan"
	ScreenCheckIPSweep                 = "ip-sweep"
	ScreenCheckLimitSessionSource      = "limit-session-source"
	ScreenCheckLimitSessionDestination = "limit-session-destination"
	ScreenCheckAlarmWithoutDrop        = "alarm-without-drop"

	// DefaultMaxSessionsPerSource is the userspace dataplane's built-in
	// per-(ingress zone, source IP, worker) concurrent session quota (#11057,
	// #19317). MUST stay in lockstep with `session::DEFAULT_MAX_SESSIONS_PER_SOURCE`
	// in userspace-dp/src/session/mod.rs.
	DefaultMaxSessionsPerSource = 4096

	// ScreenDefaultSourceQuotaName is the synthetic inventory name used by
	// structured REST/gRPC screen views to surface the built-in/global default
	// per-source session quota when active (#19317).
	ScreenDefaultSourceQuotaName = "(default-source-session-quota)"
)

// EffectiveSourceSessionLimitSource describes where a zone or profile's
// effective per-source session limit originates (#19317).
type EffectiveSourceSessionLimitSource string

const (
	SourceSessionLimitConfigured EffectiveSourceSessionLimitSource = "configured"
	SourceSessionLimitDefault    EffectiveSourceSessionLimitSource = "default"
	SourceSessionLimitUnlimited  EffectiveSourceSessionLimitSource = "unlimited"
)

// EffectiveDefaultSourceSessionLimit returns the active global default
// per-(ingress zone, source IP, worker) session quota for cfg and whether
// that default quota is enabled (#19317).
//
// Precedence:
//   - Unset (`DefaultSourceSessionLimitSet == false`): (4096, true)
//   - Explicit `unlimited` (`DefaultSourceSessionLimitSet == true && Limit <= 0`): (0, false)
//   - Explicit positive N (`Limit > 0`): (N, true)
func EffectiveDefaultSourceSessionLimit(cfg *Config) (int, bool) {
	if cfg != nil && cfg.Security.Flow.DefaultSourceSessionLimitSet {
		if cfg.Security.Flow.DefaultSourceSessionLimit <= 0 {
			return 0, false
		}
		return cfg.Security.Flow.DefaultSourceSessionLimit, true
	}
	return DefaultMaxSessionsPerSource, true
}

// EffectiveProfileSourceSessionLimit resolves the effective per-worker
// source session limit for screen profile p under config cfg (#19317).
// A nil profile represents an unscreened zone (falls back to the global
// default). Precedence MUST match Rust `new_flow_session_limit_drop`:
//  1. Profile sets `limit-session source-ip-based unlimited` -> (0, unlimited)
//  2. Profile sets positive `limit-session source-ip-based <N>` -> (N, configured)
//  3. Global `security flow default-source-session-limit unlimited` -> (0, unlimited)
//  4. Global `security flow default-source-session-limit <N>` -> (N, default)
//  5. Built-in default -> (4096, default)
func EffectiveProfileSourceSessionLimit(p *ScreenProfile, cfg *Config) (int, EffectiveSourceSessionLimitSource) {
	if p != nil && !p.BadNumericUnresolved {
		if p.LimitSession.SourceIPBasedUnlimited {
			return 0, SourceSessionLimitUnlimited
		}
		if p.LimitSession.SourceIPBased > 0 {
			return p.LimitSession.SourceIPBased, SourceSessionLimitConfigured
		}
	}
	if limit, enabled := EffectiveDefaultSourceSessionLimit(cfg); enabled {
		return limit, SourceSessionLimitDefault
	}
	return 0, SourceSessionLimitUnlimited
}

// DefaultSourceSessionLimitLine returns the single-sourced operator status
// line describing the active global default source session quota (#19317),
// shared by CLI and gRPC `show security screen`.
func DefaultSourceSessionLimitLine(cfg *Config) string {
	limit, enabled := EffectiveDefaultSourceSessionLimit(cfg)
	if !enabled {
		return "Default source session quota: unlimited (disabled via 'security flow default-source-session-limit unlimited')"
	}
	if cfg != nil && cfg.Security.Flow.DefaultSourceSessionLimitSet {
		return fmt.Sprintf("Default source session quota: %d per source IP, ingress zone, and worker (configured via 'security flow default-source-session-limit')", limit)
	}
	return fmt.Sprintf("Default source session quota: %d per source IP, ingress zone, and worker (override or disable via 'security flow default-source-session-limit')", limit)
}

// ZoneSourceSessionLimitLine returns the single-sourced zone-detail status line
// describing the effective per-source session quota for an unscreened or inert
// zone (#19317), shared by CLI and gRPC `show security zones detail`.
func ZoneSourceSessionLimitLine(p *ScreenProfile, cfg *Config) string {
	limit, src := EffectiveProfileSourceSessionLimit(p, cfg)
	switch src {
	case SourceSessionLimitConfigured:
		return fmt.Sprintf("Source session quota: %d/worker (configured screen limit-session)", limit)
	case SourceSessionLimitDefault:
		if cfg != nil && cfg.Security.Flow.DefaultSourceSessionLimitSet {
			return fmt.Sprintf("Source session quota: %d/worker (global default via 'security flow default-source-session-limit')", limit)
		}
		return fmt.Sprintf("Source session quota: %d/worker (default; override or disable via 'security flow default-source-session-limit')", limit)
	default:
		if p != nil && !p.BadNumericUnresolved && p.LimitSession.SourceIPBasedUnlimited {
			return "Source session quota: unlimited (profile limit-session source-ip-based unlimited)"
		}
		return "Source session quota: unlimited (disabled via 'security flow default-source-session-limit unlimited')"
	}
}

// FormatSourceSessionLimitDetailColumns returns the (Value, Default) columns
// for the `Session limit source (limit-session-source)` row in CLI and gRPC
// `show security screen ids-option <name> detail` (#19317).
func FormatSourceSessionLimitDetailColumns(p *ScreenProfile, cfg *Config) (val, def string) {
	defLimit, defEnabled := EffectiveDefaultSourceSessionLimit(cfg)
	if defEnabled {
		def = fmt.Sprintf("%d/worker", defLimit)
	} else {
		def = "unlimited"
	}
	limit, src := EffectiveProfileSourceSessionLimit(p, cfg)
	switch src {
	case SourceSessionLimitConfigured:
		return fmt.Sprintf("%d", limit), def
	case SourceSessionLimitDefault:
		return fmt.Sprintf("%d/worker", limit), def
	default:
		return "unlimited", def
	}
}

// ScreenChecksForConfig returns the effective enforced screen check names for
// profile p under config cfg (#19317). Unlike the profile-only ScreenChecks(p),
// this includes ScreenCheckLimitSessionSource whenever the effective per-source
// quota is active (either explicitly configured on p or inherited from the
// built-in/global default), and omits it when unlimited. A nil profile still
// returns nil (#3476 tolerant-load safety).
func ScreenChecksForConfig(p *ScreenProfile, cfg *Config) []string {
	if p == nil {
		return nil
	}
	checks := ScreenChecks(p)
	_, src := EffectiveProfileSourceSessionLimit(p, cfg)
	if src != SourceSessionLimitDefault {
		return checks
	}
	// Insert limit-session-source in the canonical position (before
	// limit-session-destination and alarm-without-drop).
	out := make([]string, 0, len(checks)+1)
	inserted := false
	for _, c := range checks {
		if !inserted && (c == ScreenCheckLimitSessionDestination || c == ScreenCheckAlarmWithoutDrop) {
			out = append(out, ScreenCheckLimitSessionSource)
			inserted = true
		}
		out = append(out, c)
	}
	if !inserted {
		out = append(out, ScreenCheckLimitSessionSource)
	}
	return out
}

// ScreenThresholdsForConfig returns the effective numeric thresholds for
// profile p under config cfg (#19317), including the effective default
// per-source session quota under ScreenCheckLimitSessionSource when active and
// not overridden or disabled. A nil profile returns nil (#3476).
func ScreenThresholdsForConfig(p *ScreenProfile, cfg *Config) map[string]int {
	if p == nil {
		return nil
	}
	thresholds := ScreenThresholds(p)
	limit, src := EffectiveProfileSourceSessionLimit(p, cfg)
	if src != SourceSessionLimitDefault {
		return thresholds
	}
	if thresholds == nil {
		thresholds = make(map[string]int, 1)
	}
	thresholds[ScreenCheckLimitSessionSource] = limit
	return thresholds
}

// ScreenEnabledCheckListForConfig renders the effective enabled screen checks
// for profile p under config cfg (#19317). Configured thresholds render as
// `<check>(threshold:<N>)`; an inherited default per-source quota renders as
// `limit-session-source(default:<N>/worker)` so operators can immediately tell
// an inherited default apart from an explicit screen rule.
func ScreenEnabledCheckListForConfig(p *ScreenProfile, cfg *Config) []string {
	if p == nil {
		return nil
	}
	checks := ScreenChecksForConfig(p, cfg)
	profileUnlimited := !p.BadNumericUnresolved && p.LimitSession.SourceIPBasedUnlimited
	if len(checks) == 0 && !profileUnlimited {
		return nil
	}
	thresholds := ScreenThresholdsForConfig(p, cfg)
	_, srcLim := EffectiveProfileSourceSessionLimit(p, cfg)
	out := make([]string, 0, len(checks)+1)
	insertedUnlimited := false
	for _, c := range checks {
		if profileUnlimited && !insertedUnlimited &&
			(c == ScreenCheckLimitSessionDestination || c == ScreenCheckAlarmWithoutDrop) {
			out = append(out, ScreenCheckLimitSessionSource+"(unlimited)")
			insertedUnlimited = true
		}
		if c == ScreenCheckLimitSessionSource && srcLim == SourceSessionLimitDefault {
			if v, ok := thresholds[c]; ok {
				out = append(out, fmt.Sprintf("%s(default:%d/worker)", c, v))
				continue
			}
		}
		key := c
		if c == ScreenCheckSynFlood {
			key = ScreenThreshSynFloodAttack
		}
		if v, ok := thresholds[key]; ok {
			out = append(out, fmt.Sprintf("%s(threshold:%d)", c, v))
			continue
		}
		out = append(out, c)
	}
	if profileUnlimited && !insertedUnlimited {
		out = append(out, ScreenCheckLimitSessionSource+"(unlimited)")
	}
	return out
}

// Threshold keys that do not map onto a single presence check name. The
// SYN-flood profile carries several distinct numeric thresholds, so they are
// keyed individually rather than collapsed onto the `syn-flood` presence token.
const (
	ScreenThreshSynFloodAttack      = "syn-flood-attack-threshold"
	ScreenThreshSynFloodAlarm       = "syn-flood-alarm-threshold"
	ScreenThreshSynFloodSource      = "syn-flood-source-threshold"
	ScreenThreshSynFloodDestination = "syn-flood-destination-threshold"
	ScreenThreshSynFloodTimeout     = "syn-flood-timeout"
)

// ScreenChecks returns the enabled screen check names for a profile, in a
// stable order. A nil profile (reachable on the tolerant / HA-sync config path
// the runtime walker skips) renders as "no checks" (nil) rather than panicking.
//
// The returned set is a superset of the checks the dataplane enforces for the
// profile: every check buildScreenSnapshots feeds to the userspace helper has a
// corresponding token here. This is the single source of truth for both the
// REST and gRPC screen inventories (#3327).
func ScreenChecks(p *ScreenProfile) []string {
	if p == nil {
		return nil
	}
	var checks []string
	if p.TCP.SynFlood != nil {
		checks = append(checks, ScreenCheckSynFlood)
	}
	if p.TCP.Land {
		checks = append(checks, ScreenCheckLand)
	}
	if p.TCP.WinNuke {
		checks = append(checks, ScreenCheckWinNuke)
	}
	if p.TCP.SynFrag {
		checks = append(checks, ScreenCheckSynFrag)
	}
	if p.TCP.SynFin {
		checks = append(checks, ScreenCheckSynFin)
	}
	if p.TCP.NoFlag {
		checks = append(checks, ScreenCheckTCPNoFlag)
	}
	if p.TCP.FinNoAck {
		checks = append(checks, ScreenCheckFinNoAck)
	}
	if p.TCP.PortScanThreshold > 0 {
		checks = append(checks, ScreenCheckPortScan)
	}
	if p.ICMP.PingDeath {
		checks = append(checks, ScreenCheckPingDeath)
	}
	if p.ICMP.Fragment {
		checks = append(checks, ScreenCheckICMPFragment)
	}
	if p.ICMP.FloodThreshold > 0 {
		checks = append(checks, ScreenCheckICMPFlood)
	}
	if p.UDP.FloodThreshold > 0 {
		checks = append(checks, ScreenCheckUDPFlood)
	}
	if p.IP.SourceRouteOption {
		checks = append(checks, ScreenCheckSourceRouteOption)
	}
	if p.IP.TearDrop {
		checks = append(checks, ScreenCheckTearDrop)
	}
	if p.IP.IPSweepThreshold > 0 {
		checks = append(checks, ScreenCheckIPSweep)
	}
	if p.LimitSession.SourceIPBased > 0 {
		checks = append(checks, ScreenCheckLimitSessionSource)
	}
	if p.LimitSession.DestinationIPBased > 0 {
		checks = append(checks, ScreenCheckLimitSessionDestination)
	}
	// #15649 V10-04: alarm-without-drop is a profile-wide modifier, not a
	// check, but the structured inventory must expose it or an audit-only
	// profile is indistinguishable from a drop-enforcing one. It sorts
	// last so existing check order is unchanged for drop profiles (which
	// never emit it).
	if p.AlarmWithoutDrop {
		checks = append(checks, ScreenCheckAlarmWithoutDrop)
	}
	return checks
}

// ScreenThresholds returns the configured numeric thresholds for a profile,
// keyed by check name (or by a SYN-flood-specific key for the several
// SYN-flood sub-thresholds). Only thresholds explicitly configured to a
// positive value are included; a nil profile or one carrying no numeric
// threshold returns nil. This lets a structured-state consumer distinguish a
// default threshold from an intentionally tight (or accidentally clamped) one
// (#3327).
func ScreenThresholds(p *ScreenProfile) map[string]int {
	if p == nil {
		return nil
	}
	thresholds := make(map[string]int)
	if p.ICMP.FloodThreshold > 0 {
		thresholds[ScreenCheckICMPFlood] = p.ICMP.FloodThreshold
	}
	if p.UDP.FloodThreshold > 0 {
		thresholds[ScreenCheckUDPFlood] = p.UDP.FloodThreshold
	}
	if p.TCP.PortScanThreshold > 0 {
		thresholds[ScreenCheckPortScan] = p.TCP.PortScanThreshold
	}
	if p.IP.IPSweepThreshold > 0 {
		thresholds[ScreenCheckIPSweep] = p.IP.IPSweepThreshold
	}
	if p.LimitSession.SourceIPBased > 0 {
		thresholds[ScreenCheckLimitSessionSource] = p.LimitSession.SourceIPBased
	}
	if p.LimitSession.DestinationIPBased > 0 {
		thresholds[ScreenCheckLimitSessionDestination] = p.LimitSession.DestinationIPBased
	}
	if sf := p.TCP.SynFlood; sf != nil {
		if sf.AttackThreshold > 0 {
			thresholds[ScreenThreshSynFloodAttack] = sf.AttackThreshold
		}
		if sf.AlarmThreshold > 0 {
			thresholds[ScreenThreshSynFloodAlarm] = sf.AlarmThreshold
		}
		if sf.SourceThreshold > 0 {
			thresholds[ScreenThreshSynFloodSource] = sf.SourceThreshold
		}
		if sf.DestinationThreshold > 0 {
			thresholds[ScreenThreshSynFloodDestination] = sf.DestinationThreshold
		}
		if sf.Timeout > 0 {
			thresholds[ScreenThreshSynFloodTimeout] = sf.Timeout
		}
	}
	if len(thresholds) == 0 {
		return nil
	}
	return thresholds
}

// ScreenEnabledCheckList renders the enabled screen checks for a profile as a
// stable, SSOT-sourced list, each threshold-bearing token annotated with its
// configured value (e.g. "icmp-flood(threshold:1000)"). It is the single
// rendering of the enabled-screen inventory shared by every enabled-only text
// renderer — REST/gRPC `show security zones`/`show security screen` and the
// equivalent local-CLI views — so none of them can drift from ScreenChecks /
// ScreenThresholds (#3327). Before #3327 each renderer hand-built its own
// presence list and silently omitted port-scan, ip-sweep, the source/
// destination session limits, and icmp-fragment even though the compiler and
// userspace dataplane fully enforce them. A nil profile or one with no enabled
// check returns nil.
func ScreenEnabledCheckList(p *ScreenProfile) []string {
	checks := ScreenChecks(p)
	if len(checks) == 0 {
		return nil
	}
	thresholds := ScreenThresholds(p)
	out := make([]string, 0, len(checks))
	for _, c := range checks {
		// SYN-flood keys its numeric value under the attack-threshold key
		// rather than the bare "syn-flood" presence token.
		key := c
		if c == ScreenCheckSynFlood {
			key = ScreenThreshSynFloodAttack
		}
		if v, ok := thresholds[key]; ok {
			out = append(out, fmt.Sprintf("%s(threshold:%d)", c, v))
			continue
		}
		out = append(out, c)
	}
	return out
}
