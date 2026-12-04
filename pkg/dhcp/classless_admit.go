package dhcp

import (
	"log/slog"
	"net/netip"
	"os"
)

// ClasslessTrustOverrideEnv is the sole canonical environment variable name
// for the explicit operator escape hatch permitting otherwise-refused DHCP
// classless routes (#9943, #10762, #11383, #11426) and martian DHCP gateways
// (#10728). Unset by default; only exact value "1" enables the override.
// The cluster control/fabric fence (#11362) never yields to this override.
const ClasslessTrustOverrideEnv = "XPF_DHCP_TRUST_CLASSLESS_OVERRIDE"

// TrustClasslessOverride reports whether the explicit operator trust override
// is enabled. This is the single production reader for
// ClasslessTrustOverrideEnv (#17329).
func TrustClasslessOverride() bool {
	return os.Getenv(ClasslessTrustOverrideEnv) == "1"
}

// Canonical gate names in evaluation order. Non-overridable gates precede all
// overridable gates so a hard fence can never be bypassed or shadowed when
// XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1 is set.
const (
	ClasslessGateInvalidPrefix   = "invalid-prefix"
	ClasslessGateUnknown         = "unknown-gate"
	ClasslessGateFencedInventory = "fenced-inventory"
	ClasslessGateFenced          = "fenced"
	ClasslessGateConnected       = "connected"
	ClasslessGateInventory       = "inventory"
	ClasslessGateUnsafe          = "unsafe"
	ClasslessGateOperator        = "operator"
	ClasslessGateDynamic         = "dynamic"
)

// ClasslessAdmitFacts holds the normalized, backend-independent route and
// inventory evidence for evaluating whether a DHCP/RIO classless prefix may be
// admitted into a routing table.
type ClasslessAdmitFacts struct {
	Learned            netip.Prefix
	Fenced             []netip.Prefix
	FencedInventoryErr error
	Connected          []netip.Prefix
	Operators          []netip.Prefix
	Dynamic            []netip.Prefix
	InventoryErr       error
}

// ClasslessAdmitGate is one row in the canonical ordered admission policy table.
type ClasslessAdmitGate struct {
	Name        string
	Overridable bool
	Check       func(f ClasslessAdmitFacts) (covering netip.Prefix, reason string, triggered bool)
}

// ClasslessAdmitHit records a single gate row that triggered for a route.
type ClasslessAdmitHit struct {
	Gate        string
	Overridable bool
	Covering    netip.Prefix
	Reason      string
}

// ClasslessAdmitVerdict is the result of EvaluateClasslessAdmit.
//
// Admit is true iff no non-overridable gate triggered and either no overridable
// gate triggered or trust is true.
//
// When Admit is false, Gate/Reason/Covering identify the blocking gate and Hits
// contains that single blocking hit. When Admit is true and trust overrode one
// or more gates, Gate/Reason/Covering identify the first overridden gate and
// Hits contains every overridden gate in table order so callers emit a loud
// security warning for each overridden condition.
type ClasslessAdmitVerdict struct {
	Admit    bool
	Gate     string
	Reason   string
	Covering netip.Prefix
	Hits     []ClasslessAdmitHit
}

// covers reports whether covering prefix p contains learned prefix l in the
// same address family (p is at least as broad as l).
//
// When allowEqualDefaultOnly is false (operator statics, connected, and fenced
// prefixes), a /0 covering prefix contains every same-family destination
// (#9943). When allowEqualDefaultOnly is true (dynamic RIB routes), a /0
// prefix does not protect more-specific destinations (#11426), but an equal /0
// still matches an explicit /0 learned route (#11738).
func covers(p, l netip.Prefix, allowEqualDefaultOnly bool) bool {
	if !p.IsValid() || !l.IsValid() {
		return false
	}
	if p.Addr().BitLen() != l.Addr().BitLen() {
		return false
	}
	if p.Bits() == 0 && allowEqualDefaultOnly && l.Bits() != 0 {
		return false
	}
	return p.Bits() <= l.Bits() && p.Contains(l.Addr())
}

// ClasslessPrefixCovers reports whether covering prefix p contains learned
// prefix l under the shared classless containment predicate. When
// allowEqualDefaultOnly is true (dynamic RIB routes), a /0 prefix only covers
// an equal /0 learned route; when false (operator/connected/fenced), /0 covers
// every same-family prefix.
func ClasslessPrefixCovers(p, l netip.Prefix, allowEqualDefaultOnly bool) bool {
	return covers(p, l, allowEqualDefaultOnly)
}

// ClasslessCoveringPrefix returns the most-specific prefix in prefixes that
// covers learned under covers(..., allowEqualDefaultOnly). Ties break by first
// occurrence so results are deterministic.
func ClasslessCoveringPrefix(prefixes []netip.Prefix, learned netip.Prefix, allowEqualDefaultOnly bool) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for _, p := range prefixes {
		if !covers(p, learned, allowEqualDefaultOnly) {
			continue
		}
		masked := p.Masked()
		if !found || masked.Bits() > best.Bits() {
			best = masked
			found = true
		}
	}
	return best, found
}

// classlessAdmitGates is the single canonical ordered policy table shared by
// FRR rendering, non-management DHCP route collection, and management-VRF
// netlink reconciliation (#17329).
var classlessAdmitGates = []ClasslessAdmitGate{
	{
		Name:        ClasslessGateFencedInventory,
		Overridable: false,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if f.FencedInventoryErr != nil {
				return netip.Prefix{}, f.FencedInventoryErr.Error(), true
			}
			return netip.Prefix{}, "", false
		},
	},
	{
		Name:        ClasslessGateFenced,
		Overridable: false,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if cov, ok := ClasslessCoveringPrefix(f.Fenced, f.Learned, false); ok {
				return cov, cov.String(), true
			}
			return netip.Prefix{}, "", false
		},
	},
	{
		Name:        ClasslessGateConnected,
		Overridable: true,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if cov, ok := ClasslessCoveringPrefix(f.Connected, f.Learned, false); ok {
				return cov, cov.String(), true
			}
			return netip.Prefix{}, "", false
		},
	},
	{
		Name:        ClasslessGateInventory,
		Overridable: true,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if f.InventoryErr != nil {
				return netip.Prefix{}, f.InventoryErr.Error(), true
			}
			return netip.Prefix{}, "", false
		},
	},
	{
		Name:        ClasslessGateUnsafe,
		Overridable: true,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if ClasslessRouteIsTooBroad(f.Learned) {
				return netip.Prefix{}, "broad", true
			}
			if ClasslessRouteIsMartian(f.Learned) {
				return netip.Prefix{}, "martian", true
			}
			return netip.Prefix{}, "", false
		},
	},
	{
		Name:        ClasslessGateOperator,
		Overridable: true,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if cov, ok := ClasslessCoveringPrefix(f.Operators, f.Learned, false); ok {
				return cov, cov.String(), true
			}
			return netip.Prefix{}, "", false
		},
	},
	{
		Name:        ClasslessGateDynamic,
		Overridable: true,
		Check: func(f ClasslessAdmitFacts) (netip.Prefix, string, bool) {
			if cov, ok := ClasslessCoveringPrefix(f.Dynamic, f.Learned, true); ok {
				return cov, cov.String(), true
			}
			return netip.Prefix{}, "", false
		},
	},
}

// ClasslessAdmitGates returns a shallow copy of the canonical ordered gate
// table for inspection and parity testing.
func ClasslessAdmitGates() []ClasslessAdmitGate {
	out := make([]ClasslessAdmitGate, len(classlessAdmitGates))
	copy(out, classlessAdmitGates)
	return out
}

// EvaluateClasslessAdmit evaluates facts against the canonical ordered gate
// table under the given trust override setting.
func EvaluateClasslessAdmit(f ClasslessAdmitFacts, trust bool) ClasslessAdmitVerdict {
	return evaluateClasslessAdmitWithGates(f, trust, classlessAdmitGates)
}

// EvaluateClasslessAdmitGate evaluates a single named row from the canonical
// ordered gate table. Upstream collectors (such as collectDHCPRoutes for
// non-management connected subnets) use this to enforce their stage through
// the same policy table without prematurely tripping downstream stages or
// duplicating trust/containment logic.
//
// Fail-closed guarantees (#17329):
//   - An unknown gateName returns a non-overridable refusal rather than Admit=true.
//   - When the requested gate is overridable, all non-overridable fence gates
//     (e.g. #11362 cluster control/fabric fences) are always prepended so a
//     caller supplying Fenced/FencedInventoryErr can never bypass them.
func EvaluateClasslessAdmitGate(gateName string, f ClasslessAdmitFacts, trust bool) ClasslessAdmitVerdict {
	var target *ClasslessAdmitGate
	fences := make([]ClasslessAdmitGate, 0, len(classlessAdmitGates))
	for i := range classlessAdmitGates {
		g := classlessAdmitGates[i]
		if !g.Overridable {
			fences = append(fences, g)
		}
		if g.Name == gateName {
			target = &classlessAdmitGates[i]
		}
	}
	if target == nil {
		hit := ClasslessAdmitHit{
			Gate:        ClasslessGateUnknown,
			Overridable: false,
			Reason:      "unknown gate",
		}
		return ClasslessAdmitVerdict{
			Admit:  false,
			Gate:   hit.Gate,
			Reason: hit.Reason,
			Hits:   []ClasslessAdmitHit{hit},
		}
	}
	if target.Overridable {
		gates := append(fences, *target)
		return evaluateClasslessAdmitWithGates(f, trust, gates)
	}
	return evaluateClasslessAdmitWithGates(f, trust, []ClasslessAdmitGate{*target})
}

func evaluateClasslessAdmitWithGates(f ClasslessAdmitFacts, trust bool, gates []ClasslessAdmitGate) ClasslessAdmitVerdict {
	if !f.Learned.IsValid() {
		hit := ClasslessAdmitHit{
			Gate:        ClasslessGateInvalidPrefix,
			Overridable: false,
			Reason:      "invalid prefix",
		}
		return ClasslessAdmitVerdict{
			Admit:  false,
			Gate:   hit.Gate,
			Reason: hit.Reason,
			Hits:   []ClasslessAdmitHit{hit},
		}
	}
	var hits []ClasslessAdmitHit
	for _, g := range gates {
		cov, reason, triggered := g.Check(f)
		if !triggered {
			continue
		}
		hit := ClasslessAdmitHit{
			Gate:        g.Name,
			Overridable: g.Overridable,
			Covering:    cov,
			Reason:      reason,
		}
		if !g.Overridable || !trust {
			return ClasslessAdmitVerdict{
				Admit:    false,
				Gate:     hit.Gate,
				Reason:   hit.Reason,
				Covering: hit.Covering,
				Hits:     []ClasslessAdmitHit{hit},
			}
		}
		hits = append(hits, hit)
	}
	if len(hits) == 0 {
		return ClasslessAdmitVerdict{Admit: true}
	}
	return ClasslessAdmitVerdict{
		Admit:    true,
		Gate:     hits[0].Gate,
		Reason:   hits[0].Reason,
		Covering: hits[0].Covering,
		Hits:     hits,
	}
}

// ClasslessAdmitBackend identifies which route consumer is logging an admission
// verdict so existing message prefixes and structured attribute names stay
// stable across backends.
type ClasslessAdmitBackend int

const (
	ClasslessBackendFRR ClasslessAdmitBackend = iota
	ClasslessBackendMgmtVRF
)

// ClasslessAdmitLogContext carries caller-specific route metadata attached to
// warnings emitted by LogClasslessAdmitVerdict.
type ClasslessAdmitLogContext struct {
	Backend         ClasslessAdmitBackend
	Destination     string
	Gateway         string
	Interface       string
	VRF             string
	Table           int
	FencedInterface func(netip.Prefix) string
	DynamicProtocol func(netip.Prefix) any
	InventoryErr    error
}

// LogClasslessAdmitVerdict emits the security warning(s) for any gate hits
// recorded in verdict, preserving each backend's existing message prefixes and
// structured fields. Clean admissions (no gate hits) emit nothing.
func LogClasslessAdmitVerdict(verdict ClasslessAdmitVerdict, ctx ClasslessAdmitLogContext) {
	if len(verdict.Hits) == 0 {
		return
	}
	overridden := verdict.Admit
	for _, hit := range verdict.Hits {
		switch ctx.Backend {
		case ClasslessBackendMgmtVRF:
			logMgmtVRFClasslessHit(hit, overridden, ctx)
		default:
			logFRRClasslessHit(hit, overridden, ctx)
		}
	}
}

func logFRRClasslessHit(hit ClasslessAdmitHit, overridden bool, ctx ClasslessAdmitLogContext) {
	switch hit.Gate {
	case ClasslessGateInvalidPrefix, ClasslessGateUnknown:
		slog.Warn("SECURITY: refusing DHCP classless route (invalid prefix or unknown gate, #17329)",
			"destination", ctx.Destination, "gate", hit.Gate, "reason", hit.Reason,
			"gateway", ctx.Gateway, "vrf", ctx.VRF)
	case ClasslessGateFencedInventory:
		slog.Warn("SECURITY: refusing DHCP classless route without a "+
			"complete fenced prefix inventory (#11362)",
			"destination", ctx.Destination, "gateway", ctx.Gateway, "vrf", ctx.VRF)
	case ClasslessGateFenced:
		slog.Warn("SECURITY: suppressing DHCP classless route inside "+
			"a fenced connected prefix (#11362)",
			"destination", ctx.Destination, "connected", hit.Covering.String(),
			"gateway", ctx.Gateway, "vrf", ctx.VRF)
	case ClasslessGateConnected:
		attrs := []any{
			"destination", ctx.Destination,
			"connected", hit.Covering.String(),
			"gateway", ctx.Gateway,
		}
		if ctx.Interface != "" {
			attrs = append(attrs, "interface", ctx.Interface)
		}
		if overridden {
			attrs = append(attrs, "env", ClasslessTrustOverrideEnv, "vrf", ctx.VRF)
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"inside a connected subnet (#10762)", attrs...)
		} else {
			attrs = append(attrs, "vrf", ctx.VRF)
			slog.Warn("SECURITY: suppressing DHCP classless route inside "+
				"a connected subnet (#10762)", attrs...)
		}
	case ClasslessGateInventory:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"despite incomplete RIB inventory (#11426)",
				"destination", ctx.Destination, "gateway", ctx.Gateway,
				"env", ClasslessTrustOverrideEnv, "vrf", ctx.VRF)
		} else {
			slog.Warn("SECURITY: refusing DHCP classless route without a "+
				"complete same-table RIB inventory (#11426)",
				"destination", ctx.Destination, "gateway", ctx.Gateway, "vrf", ctx.VRF)
		}
	case ClasslessGateUnsafe:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows "+
				"an unsafe route (#9943)",
				"destination", ctx.Destination, "reason", hit.Reason,
				"gateway", ctx.Gateway, "env", ClasslessTrustOverrideEnv,
				"vrf", ctx.VRF)
		} else {
			slog.Warn("SECURITY: refusing unsafe DHCP classless route "+
				"(broad/martian prefix, #9943)",
				"destination", ctx.Destination, "reason", hit.Reason,
				"gateway", ctx.Gateway, "vrf", ctx.VRF)
		}
	case ClasslessGateOperator:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"covered by a configured static route (#9943)",
				"destination", ctx.Destination, "static_destination", hit.Covering.String(),
				"gateway", ctx.Gateway, "env", ClasslessTrustOverrideEnv,
				"vrf", ctx.VRF)
		} else {
			slog.Warn("SECURITY: suppressing DHCP classless route covered by "+
				"a configured static route (#9943)",
				"destination", ctx.Destination, "static_destination", hit.Covering.String(),
				"gateway", ctx.Gateway, "vrf", ctx.VRF)
		}
	case ClasslessGateDynamic:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"covered by a live same-table RIB route (#11426)",
				"destination", ctx.Destination, "rib_destination", hit.Covering.String(),
				"gateway", ctx.Gateway, "env", ClasslessTrustOverrideEnv,
				"vrf", ctx.VRF)
		} else {
			slog.Warn("SECURITY: suppressing DHCP classless route covered by "+
				"a live same-table RIB route (#11426)",
				"destination", ctx.Destination, "rib_destination", hit.Covering.String(),
				"gateway", ctx.Gateway, "vrf", ctx.VRF)
		}
	}
}

func logMgmtVRFClasslessHit(hit ClasslessAdmitHit, overridden bool, ctx ClasslessAdmitLogContext) {
	switch hit.Gate {
	case ClasslessGateInvalidPrefix, ClasslessGateUnknown:
		slog.Warn("SECURITY: refusing management-VRF DHCP classless route (invalid prefix or unknown gate, #17329)",
			"interface", ctx.Interface, "destination", ctx.Destination,
			"gate", hit.Gate, "reason", hit.Reason, "table", ctx.Table)
	case ClasslessGateFencedInventory:
		var errVal any = ctx.InventoryErr
		if errVal == nil {
			errVal = hit.Reason
		}
		slog.Warn("SECURITY: refusing management-VRF DHCP classless route "+
			"without a complete cluster control/fabric prefix inventory (#11362)",
			"interface", ctx.Interface, "destination", ctx.Destination,
			"table", ctx.Table, "err", errVal)
	case ClasslessGateFenced:
		ctrlIface := ""
		if ctx.FencedInterface != nil {
			ctrlIface = ctx.FencedInterface(hit.Covering)
		}
		slog.Warn("SECURITY: suppressing management-VRF DHCP classless route "+
			"inside a cluster control/fabric connected prefix (#11362)",
			"interface", ctx.Interface, "destination", ctx.Destination,
			"control_interface", ctrlIface,
			"connected_prefix", hit.Covering, "table", ctx.Table)
	case ClasslessGateConnected:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"inside a connected subnet (#11383)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"connected_prefix", hit.Covering, "env", ClasslessTrustOverrideEnv,
				"table", ctx.Table)
		} else {
			slog.Warn("SECURITY: suppressing management-VRF DHCP classless route "+
				"inside a connected subnet (#11383)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"connected_prefix", hit.Covering, "table", ctx.Table)
		}
	case ClasslessGateInventory:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"despite incomplete route inventory (#9943)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"env", ClasslessTrustOverrideEnv, "table", ctx.Table)
		} else {
			slog.Warn("SECURITY: refusing management-VRF DHCP classless route "+
				"without a complete route inventory (#9943)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"table", ctx.Table)
		}
	case ClasslessGateUnsafe:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows "+
				"an unsafe management-VRF route (#9943)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"reason", hit.Reason, "env", ClasslessTrustOverrideEnv,
				"table", ctx.Table)
		} else {
			slog.Warn("SECURITY: refusing unsafe management-VRF DHCP "+
				"classless route (broad/martian prefix, #9943)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"reason", hit.Reason, "table", ctx.Table)
		}
	case ClasslessGateOperator:
		if overridden {
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"covered by an operator route (#9943)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"operator_destination", hit.Covering.String(),
				"env", ClasslessTrustOverrideEnv, "table", ctx.Table)
		} else {
			slog.Warn("SECURITY: suppressing management-VRF DHCP classless route "+
				"covered by an operator route (#9943)",
				"interface", ctx.Interface, "destination", ctx.Destination,
				"operator_destination", hit.Covering.String(), "table", ctx.Table)
		}
	case ClasslessGateDynamic:
		attrs := []any{
			"interface", ctx.Interface,
			"destination", ctx.Destination,
			"rib_destination", hit.Covering,
		}
		if ctx.DynamicProtocol != nil {
			if proto := ctx.DynamicProtocol(hit.Covering); proto != nil {
				attrs = append(attrs, "protocol", proto)
			}
		}
		if overridden {
			attrs = append(attrs, "env", ClasslessTrustOverrideEnv, "table", ctx.Table)
			slog.Warn("SECURITY: DHCP classless trust override allows a route "+
				"covered by a live management-VRF RIB route (#11426)", attrs...)
		} else {
			attrs = append(attrs, "table", ctx.Table)
			slog.Warn("SECURITY: suppressing management-VRF DHCP classless route "+
				"covered by a live RIB route (#11426)", attrs...)
		}
	}
}
