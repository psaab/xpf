package policymatch

import (
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// ruleMatchOutcome classifies one policy rule against a simulator Query
// (#19638 / #19639). Rules whose predicates all resolve return ruleMatchYes or
// ruleMatchNo; rules whose L3/L4/address/scheduler criteria pass but depend on
// missing L7 classification or unavailable GeoIP data return an indeterminate
// outcome so the simulator never fabricates a definite terminal match.
type ruleMatchOutcome uint8

const (
	ruleMatchNo ruleMatchOutcome = iota
	ruleMatchYes
	ruleMatchDynamicIndeterminate
	ruleMatchGeoUnresolved
)

// policyHasDynamicApp reports whether pol carries any L7 DPI dynamic-application
// or application-category constraint.
func policyHasDynamicApp(pol *config.Policy) bool {
	return pol != nil && (len(pol.Match.DynamicApplications) > 0 || len(pol.Match.ApplicationCategories) > 0)
}

// evalDynamicAppMatch evaluates a policy's L7 dynamic-application and
// application-category constraints against optional query classification
// evidence (#19638 / PM01), mirroring userspace-dp/src/policy_dpi.rs and
// userspace-dp/src/dpi/mod.rs.
//
// Multi-dimension soundness: evaluates both DynamicApplications and
// ApplicationCategories so a definite mismatch (ruleMatchNo) on one dimension
// overrides an indeterminate outcome on the other within the same rule.
func evalDynamicAppMatch(cfg *config.Config, pol *config.Policy, qApp, qCat string) ruleMatchOutcome {
	if !policyHasDynamicApp(pol) {
		return ruleMatchYes
	}
	qApp = strings.TrimSpace(qApp)
	qCat = strings.TrimSpace(qCat)

	appOutcome := ruleMatchYes
	if len(pol.Match.DynamicApplications) > 0 && !dynamicListContainsAny(pol.Match.DynamicApplications) {
		if qApp == "" {
			appOutcome = ruleMatchDynamicIndeterminate
		} else {
			matched := false
			hostIndeterminate := false
			qIsHostEvidence := false
			if _, ok := stripHostPrefix(qApp); ok {
				qIsHostEvidence = true
			}
			qNoHostEvidence := !qIsHostEvidence && (canonicalL7Proto(qApp) != "" || isConfiguredCustomApp(cfg, qApp))
			for _, pat := range pol.Match.DynamicApplications {
				if dynamicAppTokenMatches(cfg, pat, qApp) {
					matched = true
					break
				}
				if _, isHostPat := stripHostPrefix(strings.TrimSpace(pat)); isHostPat && qNoHostEvidence {
					// A protocol-only or custom-app token (e.g. junos:TLS or
					// corp-cdn) carries no SNI/Host evidence, so an sni:/host:
					// pattern cannot be ruled out or matched against its name.
					hostIndeterminate = true
				}
			}
			switch {
			case matched:
				appOutcome = ruleMatchYes
			case hostIndeterminate:
				appOutcome = ruleMatchDynamicIndeterminate
			default:
				appOutcome = ruleMatchNo
			}
		}
	}

	catOutcome := ruleMatchYes
	if len(pol.Match.ApplicationCategories) > 0 && !dynamicListContainsAny(pol.Match.ApplicationCategories) {
		effCat := qCat
		if effCat == "" && qApp != "" {
			effCat = resolveDynamicAppCategory(cfg, qApp)
		}
		if effCat == "" {
			catOutcome = ruleMatchDynamicIndeterminate
		} else {
			matched := false
			for _, cat := range pol.Match.ApplicationCategories {
				if strings.EqualFold(strings.TrimSpace(cat), effCat) {
					matched = true
					break
				}
			}
			if !matched {
				catOutcome = ruleMatchNo
			}
		}
	}

	if appOutcome == ruleMatchNo || catOutcome == ruleMatchNo {
		return ruleMatchNo
	}
	if appOutcome == ruleMatchDynamicIndeterminate || catOutcome == ruleMatchDynamicIndeterminate {
		return ruleMatchDynamicIndeterminate
	}
	return ruleMatchYes
}

func dynamicListContainsAny(list []string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), "any") {
			return true
		}
	}
	return false
}

// dynamicAppTokenMatches checks whether one authored dynamic-application token
// matches query classification evidence qApp, mirroring policy_dpi.rs.
func dynamicAppTokenMatches(cfg *config.Config, ruleToken, qApp string) bool {
	rt := strings.TrimSpace(ruleToken)
	qa := strings.TrimSpace(qApp)
	if rt == "" || qa == "" {
		return false
	}
	if strings.EqualFold(rt, "any") {
		return true
	}
	if isUnknownDynamicToken(rt) {
		return isUnknownDynamicToken(qa)
	}
	if pat, ok := stripHostPrefix(rt); ok {
		if h, hasPfx := stripHostPrefix(qa); hasPfx {
			return matchHostPattern(pat, h)
		}
		// #20110: Never interpret protocol-only tokens (junos:HTTP), unknown/none
		// sentinels, or configured custom app names as raw hostnames when
		// evaluating sni:/host: patterns (prevents substring patterns like
		// sni:*http* or sni:*cdn* from falsely matching non-host tokens).
		if isUnknownDynamicToken(qa) || canonicalL7Proto(qa) != "" || isConfiguredCustomApp(cfg, qa) {
			return false
		}
		return matchHostPattern(pat, qa)
	}
	if strings.EqualFold(rt, qa) {
		return true
	}
	if rp := canonicalL7Proto(rt); rp != "" && rp == canonicalL7Proto(qa) {
		return true
	}
	return false
}

func isUnknownDynamicToken(s string) bool {
	return strings.EqualFold(s, "none") || strings.EqualFold(s, "unknown")
}

// isConfiguredCustomApp reports whether qApp names a configured custom L7
// application in cfg (#20110).
func isConfiguredCustomApp(cfg *config.Config, qApp string) bool {
	if cfg == nil || cfg.Services.AppID == nil {
		return false
	}
	qa := strings.TrimSpace(qApp)
	if qa == "" {
		return false
	}
	for name, app := range cfg.Services.AppID.CustomApps {
		if app == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(name), qa) || strings.EqualFold(strings.TrimSpace(app.Name), qa) {
			return true
		}
	}
	return false
}

func stripHostPrefix(s string) (string, bool) {
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "sni:") {
		return strings.TrimSpace(s[4:]), true
	}
	if strings.HasPrefix(lower, "host:") {
		return strings.TrimSpace(s[5:]), true
	}
	return "", false
}

const maxInlineHostLen = 255

type hostPatternKind uint8

const (
	hostPatternExact hostPatternKind = iota
	hostPatternSuffix
	hostPatternSubstring
)

type parsedHostPattern struct {
	kind  hostPatternKind
	value string
}

// parseHostPattern mirrors userspace-dp/src/dpi/catalog.rs HostPattern::parse
// (#20110):
//   - "*foo*"  -> Substring("foo")
//   - "*.foo"  -> Suffix("foo") (matches apex "foo" and "*.foo" at dot boundary)
//   - ".foo"   -> Suffix("foo") (matches apex "foo" and "*.foo" at dot boundary)
//   - "foo"    -> Exact("foo")
//   - other '*' shapes, empty strings, or inputs > 255 bytes are rejected.
func parseHostPattern(raw string) (parsedHostPattern, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), ".")
	if trimmed == "" || len(trimmed) > maxInlineHostLen || trimmed == "*" {
		return parsedHostPattern{}, false
	}
	if strings.HasPrefix(trimmed, "*") && strings.HasSuffix(trimmed, "*") && len(trimmed) >= 2 {
		inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		if inner == "" || strings.ContainsRune(inner, '*') {
			return parsedHostPattern{}, false
		}
		return parsedHostPattern{
			kind:  hostPatternSubstring,
			value: strings.ToLower(inner),
		}, true
	}
	if rest, ok := strings.CutPrefix(trimmed, "*."); ok {
		clean := strings.TrimLeft(rest, ".")
		if clean == "" || strings.ContainsRune(clean, '*') {
			return parsedHostPattern{}, false
		}
		return parsedHostPattern{
			kind:  hostPatternSuffix,
			value: strings.ToLower(clean),
		}, true
	}
	if rest, ok := strings.CutPrefix(trimmed, "."); ok {
		if rest == "" || strings.ContainsRune(rest, '*') {
			return parsedHostPattern{}, false
		}
		return parsedHostPattern{
			kind:  hostPatternSuffix,
			value: strings.ToLower(rest),
		}, true
	}
	if strings.ContainsRune(trimmed, '*') {
		return parsedHostPattern{}, false
	}
	return parsedHostPattern{
		kind:  hostPatternExact,
		value: strings.ToLower(trimmed),
	}, true
}

// matchHostPattern mirrors userspace-dp/src/dpi/catalog.rs HostPattern::parse
// and HostPattern::matches (#20110).
func matchHostPattern(pattern, host string) bool {
	hp, ok := parseHostPattern(pattern)
	if !ok {
		return false
	}
	h := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	if h == "" || len(h) > maxInlineHostLen {
		return false
	}
	switch hp.kind {
	case hostPatternExact:
		return h == hp.value
	case hostPatternSuffix:
		if h == hp.value {
			return true
		}
		return len(h) > len(hp.value) && strings.HasSuffix(h, hp.value) && h[len(h)-len(hp.value)-1] == '.'
	case hostPatternSubstring:
		return strings.Contains(h, hp.value)
	default:
		return false
	}
}

// canonicalL7Proto mirrors userspace-dp/src/dpi/mod.rs L7Proto::from_name.
func canonicalL7Proto(name string) string {
	s := strings.TrimSpace(name)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "junos:"):
		lower = lower[6:]
	case strings.HasPrefix(lower, "junos-"):
		lower = lower[6:]
	}
	switch lower {
	case "tls", "ssl", "https":
		return "tls"
	case "http":
		return "http"
	case "http2", "h2":
		return "http2"
	case "quic", "http3":
		return "quic"
	case "dns":
		return "dns"
	case "ssh":
		return "ssh"
	case "wireguard", "wg":
		return "wireguard"
	case "ntp":
		return "ntp"
	case "bgp":
		return "bgp"
	case "smtp":
		return "smtp"
	case "redis":
		return "redis"
	case "postgres", "postgresql":
		return "postgres"
	case "mysql":
		return "mysql"
	default:
		return ""
	}
}

// resolveDynamicAppCategory resolves the DPI category for a named dynamic
// application from configured custom applications or the built-in L7Proto
// default_category table (userspace-dp/src/dpi/mod.rs).
func resolveDynamicAppCategory(cfg *config.Config, qApp string) string {
	if cfg != nil && cfg.Services.AppID != nil {
		for name, app := range cfg.Services.AppID.CustomApps {
			if app == nil {
				continue
			}
			if strings.EqualFold(name, qApp) || strings.EqualFold(app.Name, qApp) {
				if cat := strings.TrimSpace(app.Category); cat != "" {
					return cat
				}
			}
		}
	}
	switch canonicalL7Proto(qApp) {
	case "tls":
		return "encrypted"
	case "http", "http2", "quic":
		return "web"
	case "dns", "ntp":
		return "infrastructure"
	case "ssh":
		return "remote-access"
	case "wireguard":
		return "vpn"
	case "bgp":
		return "routing"
	case "smtp":
		return "mail"
	case "redis", "postgres", "mysql":
		return "database"
	default:
		return ""
	}
}
