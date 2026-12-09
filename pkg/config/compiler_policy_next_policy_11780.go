package config

import (
	"fmt"
	"sort"
)

func validatePolicyNextPolicyActions11780(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ps := cfg.PolicyOptions.PolicyStatements[name]
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if err := validatePolicyTermNextAction11780(name, term, true); err != nil {
				return err
			}
		}
		if ps.DefaultThen != nil {
			if err := validatePolicyTermNextAction11780(name, ps.DefaultThen, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validatePolicyTermNextAction11780(name string, term *PolicyTerm, isTerm bool) error {
	if term == nil {
		return nil
	}
	subject := fmt.Sprintf("policy-statement %q", name)
	if isTerm {
		subject = fmt.Sprintf("policy-statement %q term %q", name, term.Name)
	}
	if term.invalidNextPolicy11780 {
		value := term.invalidNextPolicyValue11780
		if value == "" {
			value = "<missing>"
		}
		return fmt.Errorf("%s: then next %q must be `then next policy` or `then next term`", subject, value)
	}
	if term.NextTerm && term.NextPolicy {
		return fmt.Errorf("%s: `then next term` conflicts with `then next policy` (specify one flow-control action)", subject)
	}
	if term.NextPolicy && term.Action != "" {
		return fmt.Errorf("%s: `then next policy` conflicts with terminal action `then %s`", subject, term.Action)
	}
	if term.NextTerm && term.Action != "" {
		return fmt.Errorf("%s: `then next term` conflicts with terminal action `then %s`", subject, term.Action)
	}
	return nil
}

// failClosedMalformedNextPolicyActions11780 makes every contradictory
// continuation state fail closed on the tolerant path: malformed
// `then next <value>`, `next term`/`next policy` beside a terminal, and
// mixed `next term` + `next policy` all force the term (or statement-level
// DefaultThen, #19331) to `reject` with both continuation markers cleared, so
// no consumer (renderer, sequence counting, narrowed-survivor, redistribute)
// can treat it as a valid fall-through or jump. Authored fields are NOT
// retained here — unlike the security-policy poison model, routing
// terms have no LenientContentDropped sentinel, so the compiled term
// itself must be the fail-closed one (mirrors
// failClosedRoutingTermTerminalConflicts).
func failClosedMalformedNextPolicyActions11780(cfg *Config) {
	if cfg == nil {
		return
	}
	for _, ps := range cfg.PolicyOptions.PolicyStatements {
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if term == nil {
				continue
			}
			if term.invalidNextPolicy11780 || (term.NextTerm && term.Action != "") ||
				(term.NextTerm && term.NextPolicy) {
				term.NextPolicy = false
				term.NextTerm = false
				term.Action = "reject"
			}
		}
		if dt := ps.DefaultThen; dt != nil &&
			(dt.invalidNextPolicy11780 || (dt.NextPolicy && dt.Action != "") ||
				(dt.NextTerm && dt.Action != "") || (dt.NextTerm && dt.NextPolicy)) {
			dt.NextPolicy = false
			dt.NextTerm = false
			dt.Action = "reject"
			ps.DefaultAction = "reject"
		}
	}
}
