package policymatch

import (
	"strings"

	"github.com/psaab/xpf/pkg/appid"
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

// customL7AssignmentsFn is a test seam for counting appid.CustomL7Assignments
// invocations per Match query (#20916).
var customL7AssignmentsFn = appid.CustomL7Assignments

// dynamicAppQueryMemo caches per-Match query resolution of the queried L7
// application's canonical built-in protocol, custom-app base protocol, and
// effective categories so many-rule / many-token misses build the sorted custom
// assignment catalog at most once per Match call (#20916).
type dynamicAppQueryMemo struct {
	cfg               *config.Config
	qApp              string
	qIsHostEvidence   bool
	qHostVal          string
	qUnknown          bool
	qCanonicalProto   string
	customChecked     bool
	isCustom          bool
	assignmentsBuilt  bool
	assignments       []appid.CustomAppAssignment
	baseProtoResolved bool
	baseProto         string
	catsResolved      bool
	cats              []string
}

func newDynamicAppQueryMemo(cfg *config.Config, qApp string) *dynamicAppQueryMemo {
	qa := strings.TrimSpace(qApp)
	h, isHost := stripHostPrefix(qa)
	return &dynamicAppQueryMemo{
		cfg:             cfg,
		qApp:            qa,
		qIsHostEvidence: isHost,
		qHostVal:        h,
		qUnknown:        isUnknownDynamicToken(qa),
		qCanonicalProto: canonicalL7Proto(qa),
	}
}

func (m *dynamicAppQueryMemo) isConfiguredCustom() bool {
	if !m.customChecked {
		m.isCustom = isConfiguredCustomApp(m.cfg, m.qApp)
		m.customChecked = true
	}
	return m.isCustom
}

func (m *dynamicAppQueryMemo) getAssignments() []appid.CustomAppAssignment {
	if !m.assignmentsBuilt {
		m.assignments = customL7AssignmentsFn(m.cfg)
		m.assignmentsBuilt = true
	}
	return m.assignments
}

func (m *dynamicAppQueryMemo) resolveBaseProto() string {
	if m.baseProtoResolved {
		return m.baseProto
	}
	m.baseProtoResolved = true
	if m.cfg == nil || m.cfg.Services.AppID == nil || m.qApp == "" {
		return ""
	}
	for _, c := range m.getAssignments() {
		if c.App == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(c.Name), m.qApp) || strings.EqualFold(strings.TrimSpace(c.App.Name), m.qApp) {
			if p := strings.TrimSpace(c.App.Protocol); p != "" {
				m.baseProto = canonicalL7Proto(p)
			}
			return m.baseProto
		}
	}
	return ""
}

func (m *dynamicAppQueryMemo) resolveCategories() []string {
	if m.catsResolved {
		return m.cats
	}
	m.catsResolved = true
	var cats []string
	appendUnique := func(cat string) {
		cat = strings.TrimSpace(cat)
		if cat == "" {
			return
		}
		for _, existing := range cats {
			if strings.EqualFold(existing, cat) {
				return
			}
		}
		cats = append(cats, cat)
	}
	if p, ok := appid.LookupBuiltinL7Protocol(m.qApp); ok {
		appendUnique(p.Category)
	} else if m.cfg != nil && m.cfg.Services.AppID != nil && m.qApp != "" {
		matchedCustom := false
		for _, c := range m.getAssignments() {
			if c.App != nil && strings.EqualFold(strings.TrimSpace(c.Name), m.qApp) {
				if cat := strings.TrimSpace(c.App.Category); cat != "" {
					appendUnique(cat)
				} else {
					appendUnique(appid.DefaultDPICustomCategory)
				}
				matchedCustom = true
				break
			}
		}
		if !matchedCustom && m.cfg.Services.AppID.ProtocolsFile != "" {
			if cat := appid.CategoryForApp(m.cfg, m.qApp, 0); cat != "" {
				appendUnique(cat)
			}
		}
	}
	if bp := m.resolveBaseProto(); bp != "" {
		if p, ok := appid.LookupBuiltinL7Protocol(bp); ok {
			appendUnique(p.Category)
		}
	}
	m.cats = cats
	return m.cats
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
	return evalDynamicAppMatchWithMemo(cfg, pol, qApp, qCat, nil)
}

func evalDynamicAppMatchWithMemo(cfg *config.Config, pol *config.Policy, qApp, qCat string, addressMemo *addressExpansionMemo) ruleMatchOutcome {
	if !policyHasDynamicApp(pol) {
		return ruleMatchYes
	}
	qApp = strings.TrimSpace(qApp)
	qCat = strings.TrimSpace(qCat)

	var dm *dynamicAppQueryMemo
	if addressMemo != nil {
		if addressMemo.dynApp == nil || addressMemo.dynApp.cfg != cfg || addressMemo.dynApp.qApp != qApp {
			addressMemo.dynApp = newDynamicAppQueryMemo(cfg, qApp)
		}
		dm = addressMemo.dynApp
	} else {
		dm = newDynamicAppQueryMemo(cfg, qApp)
	}

	appOutcome := ruleMatchYes
	if len(pol.Match.DynamicApplications) > 0 && !dynamicListContainsAny(pol.Match.DynamicApplications) {
		if qApp == "" {
			appOutcome = ruleMatchDynamicIndeterminate
		} else {
			matched := false
			hostIndeterminate := false
			qNoHostEvidence := !dm.qIsHostEvidence && (dm.qCanonicalProto != "" || dm.isConfiguredCustom())
			for _, pat := range pol.Match.DynamicApplications {
				if dynamicAppTokenMatchesWithMemo(dm, pat) {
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
		var effCats []string
		if qCat != "" {
			effCats = []string{qCat}
		} else if qApp != "" {
			effCats = dm.resolveCategories()
		}
		if len(effCats) == 0 {
			catOutcome = ruleMatchDynamicIndeterminate
		} else {
			matched := false
			for _, cat := range pol.Match.ApplicationCategories {
				want := strings.TrimSpace(cat)
				for _, got := range effCats {
					if strings.EqualFold(want, got) {
						matched = true
						break
					}
				}
				if matched {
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
	return dynamicAppTokenMatchesWithMemo(newDynamicAppQueryMemo(cfg, qApp), ruleToken)
}

func dynamicAppTokenMatchesWithMemo(dm *dynamicAppQueryMemo, ruleToken string) bool {
	rt := strings.TrimSpace(ruleToken)
	qa := dm.qApp
	if rt == "" || qa == "" {
		return false
	}
	if strings.EqualFold(rt, "any") {
		return true
	}
	if isUnknownDynamicToken(rt) {
		return dm.qUnknown
	}
	if pat, ok := stripHostPrefix(rt); ok {
		if dm.qIsHostEvidence {
			return matchHostPattern(pat, dm.qHostVal)
		}
		// #20110: Never interpret protocol-only tokens (junos:HTTP), unknown/none
		// sentinels, or configured custom app names as raw hostnames when
		// evaluating sni:/host: patterns (prevents substring patterns like
		// sni:*http* or sni:*cdn* from falsely matching non-host tokens).
		if dm.qUnknown || dm.qCanonicalProto != "" || dm.isConfiguredCustom() {
			return false
		}
		return matchHostPattern(pat, qa)
	}
	if strings.EqualFold(rt, qa) {
		return true
	}
	if rp := canonicalL7Proto(rt); rp != "" {
		if rp == dm.qCanonicalProto {
			return true
		}
		// #20111: Mirror policy_dpi.rs where a flow classified as a custom app
		// retains its underlying base L7Proto and matches rules referencing
		// that protocol.
		if bp := dm.resolveBaseProto(); bp != "" && rp == bp {
			return true
		}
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

// canonicalL7Proto resolves built-in L7 protocol names and aliases through the
// shared pkg/appid catalog SSOT, mirroring userspace-dp/src/dpi/mod.rs (#20111).
func canonicalL7Proto(name string) string {
	if p, ok := appid.LookupBuiltinL7Protocol(name); ok {
		return p.Key
	}
	return ""
}

// resolveCustomAppBaseProto returns the canonical base L7 protocol key (if any)
// configured on a matching custom L7 application (#20111).
func resolveCustomAppBaseProto(cfg *config.Config, qApp string) string {
	if cfg == nil || cfg.Services.AppID == nil {
		return ""
	}
	qa := strings.TrimSpace(qApp)
	if qa == "" {
		return ""
	}
	for _, c := range customL7AssignmentsFn(cfg) {
		if c.App == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(c.Name), qa) || strings.EqualFold(strings.TrimSpace(c.App.Name), qa) {
			if p := strings.TrimSpace(c.App.Protocol); p != "" {
				return canonicalL7Proto(p)
			}
			return ""
		}
	}
	return ""
}

// resolveDynamicAppCategories returns the DPI categories that match qApp in
// userspace-dp/src/policy_dpi.rs (#20111):
//   - Built-in L7 protocols resolve via pkg/appid.CategoryForApp, with alias/
//     prefix fallback via pkg/appid.LookupBuiltinL7Protocol.
//   - Custom applications resolve their explicit category (or "custom" default
//     via pkg/appid.CategoryForApp) AND fall back to their base L7 protocol's
//     default category when one is configured, mirroring policy_dpi.rs:136-154.
func resolveDynamicAppCategories(cfg *config.Config, qApp string) []string {
	var cats []string
	appendUnique := func(cat string) {
		cat = strings.TrimSpace(cat)
		if cat == "" {
			return
		}
		for _, existing := range cats {
			if strings.EqualFold(existing, cat) {
				return
			}
		}
		cats = append(cats, cat)
	}
	if cat := appid.CategoryForApp(cfg, qApp, 0); cat != "" {
		appendUnique(cat)
	} else if p, ok := appid.LookupBuiltinL7Protocol(qApp); ok {
		appendUnique(p.Category)
	}
	if bp := resolveCustomAppBaseProto(cfg, qApp); bp != "" {
		if p, ok := appid.LookupBuiltinL7Protocol(bp); ok {
			appendUnique(p.Category)
		}
	}
	return cats
}
